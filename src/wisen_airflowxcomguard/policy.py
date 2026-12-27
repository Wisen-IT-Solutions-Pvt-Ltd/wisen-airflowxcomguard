"""Validation policies and presets."""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field, fields, replace
from typing import Any

from .enums import GuardMode, Severity
from .exceptions import XComConfigurationError
from .sizes import parse_size

SIZE_FIELDS = (
    "warning_bytes",
    "max_bytes",
    "max_string_bytes",
    "max_binary_bytes",
    "max_inspection_bytes",
    "max_aggregate_bytes",
    "offload_threshold_bytes",
    "max_offloaded_bytes",
)
COUNT_FIELDS = (
    "max_depth",
    "max_collection_items",
    "max_dict_keys",
    "max_nodes",
    "max_mapping_items",
)
FLAG_FIELDS = (
    "detect_secrets",
    "detect_secret_values",
    "detect_dataframes",
    "detect_numpy_arrays",
    "fail_on_incomplete",
)
LIST_FIELDS = (
    "fail_rules",
    "enabled_rules",
    "disabled_rules",
    "secret_key_patterns",
    "secret_value_patterns",
    "secret_allowlist",
)
OPTIONAL_FIELDS = (
    "warning_bytes",
    "max_dict_keys",
    "enabled_rules",
    "offload_threshold_bytes",
    "max_offloaded_bytes",
)
MAX_DEPTH_LIMIT = 900
"""Airflow itself gives up at a nesting depth of 999."""


@dataclass(frozen=True)
class XComPolicy:
    """Limits and switches for an inspection.

    Sizes accept bytes or strings such as ``"48KiB"``. The defaults are recommendations of this
    package, not limits of Apache Airflow.
    """

    warning_bytes: int | str | None = None
    """Size that causes a warning. Half of ``max_bytes`` if not set."""
    max_bytes: int | str = 48 * 1024
    max_depth: int = 20
    max_collection_items: int = 10_000
    max_dict_keys: int | None = None
    """Separate limit for dictionaries. ``max_collection_items`` if not set."""
    max_string_bytes: int | str = 16 * 1024
    max_binary_bytes: int | str = 16 * 1024
    max_nodes: int = 1_000_000
    """The inspection stops after this many values."""
    max_inspection_bytes: int | str = 32 * 1024**2
    """The inspection stops once the payload is known to be larger than this."""
    max_mapping_items: int = 1024
    """Limit for ``inspect_mapping``. 1024 is also Airflow's default for ``max_map_length``."""
    max_aggregate_bytes: int | str = 10 * 1024**2
    """Projected volume of all mapped task instances together that causes a warning."""
    offload_threshold_bytes: int | str | None = None
    """Set this if the XCom backend moves values of this size or larger to object storage."""
    max_offloaded_bytes: int | str | None = None
    """Limit for values that the backend moves to object storage. No limit if not set."""
    detect_secrets: bool = True
    detect_secret_values: bool = False
    """Also search text for well-known credential formats, not only suspicious field names."""
    detect_dataframes: bool = True
    detect_numpy_arrays: bool = True
    secret_key_patterns: tuple[str, ...] = ()
    """Additional regular expressions for field names (searched, case-insensitive)."""
    secret_value_patterns: tuple[str, ...] = ()
    """Additional regular expressions for text values."""
    secret_allowlist: tuple[str, ...] = ()
    """Field names or paths (``$.auth.token``, ``*`` as wildcard) that are never reported."""
    mode: GuardMode | str = GuardMode.WARN
    fail_on: Severity | str = Severity.ERROR
    """Findings of this severity or higher are blocking."""
    fail_rules: tuple[str, ...] = ()
    """Rules whose findings are blocking whatever their severity."""
    fail_on_incomplete: bool = True
    """Whether strict mode rejects a payload that could not be inspected completely."""
    enabled_rules: tuple[str, ...] | None = None
    """If set, only these rules run."""
    disabled_rules: tuple[str, ...] = ()
    severities: Mapping[str, Severity | str] = field(default_factory=dict)
    """Severity per rule ID, to replace the default."""

    def __post_init__(self) -> None:
        for name in SIZE_FIELDS:
            value = getattr(self, name)
            if value is not None or name not in OPTIONAL_FIELDS:
                self._set(name, parse_size(value, name=name))
        for name in COUNT_FIELDS:
            value = getattr(self, name)
            if value is None and name in OPTIONAL_FIELDS:
                continue
            if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                raise XComConfigurationError(f"{name} must be a whole number of at least 1")
        for name in FLAG_FIELDS:
            if not isinstance(getattr(self, name), bool):
                raise XComConfigurationError(f"{name} must be true or false")
        for name in LIST_FIELDS:
            value = getattr(self, name)
            if value is not None or name not in OPTIONAL_FIELDS:
                self._set(name, _strings(name, value))
        self._check_order()
        self._set("mode", _choice(GuardMode, self.mode, "mode"))
        self._set("fail_on", _choice(Severity, self.fail_on, "fail_on"))
        if not isinstance(self.severities, Mapping):
            raise XComConfigurationError("severities must map rule IDs to severities")
        self._set(
            "severities",
            {
                str(rule): _choice(Severity, level, f"severity of {rule}")
                for rule, level in sorted(self.severities.items())
            },
        )
        for name in ("secret_key_patterns", "secret_value_patterns"):
            for pattern in getattr(self, name):
                try:
                    re.compile(pattern)
                except re.error as error:
                    raise XComConfigurationError(
                        f"{name}: {pattern!r} is not a regular expression ({error})"
                    ) from None

    def _check_order(self) -> None:
        if self.max_depth > MAX_DEPTH_LIMIT:
            raise XComConfigurationError(f"max_depth must not be more than {MAX_DEPTH_LIMIT}")
        if self.max_limit < 1:
            raise XComConfigurationError("max_bytes must be at least 1")
        if self.warning_bytes is None:
            self._set("warning_bytes", self.max_limit // 2)
        if self.warning_limit > self.max_limit:
            raise XComConfigurationError(
                f"warning_bytes ({self.warning_bytes}) must not be larger than "
                f"max_bytes ({self.max_bytes})"
            )
        if int(self.max_inspection_bytes) < self.max_limit:
            raise XComConfigurationError(
                "max_inspection_bytes must not be smaller than max_bytes, "
                "otherwise the limit could never be checked"
            )
        if self.max_offloaded_bytes is not None and self.offload_threshold_bytes is None:
            raise XComConfigurationError("max_offloaded_bytes needs offload_threshold_bytes")

    def _set(self, name: str, value: object) -> None:
        object.__setattr__(self, name, value)

    @property
    def max_limit(self) -> int:
        """``max_bytes`` as a number."""
        return int(self.max_bytes)

    @property
    def warning_limit(self) -> int:
        """``warning_bytes`` as a number."""
        return int(self.warning_bytes or 0)

    @property
    def dict_limit(self) -> int:
        """Largest accepted number of dictionary keys."""
        return self.max_dict_keys or self.max_collection_items

    def with_overrides(self, **changes: Any) -> XComPolicy:
        """Return a copy with other values.

        If only ``max_bytes`` changes, ``warning_bytes`` keeps its share of it.
        """
        check_names(changes)
        if "max_bytes" in changes:
            maximum = parse_size(changes["max_bytes"], name="max_bytes")
            if "warning_bytes" not in changes:
                changes["warning_bytes"] = self.warning_limit * maximum // self.max_limit
            if "max_inspection_bytes" not in changes:
                changes["max_inspection_bytes"] = max(int(self.max_inspection_bytes), maximum)
        return replace(self, **changes)

    def to_dict(self) -> dict[str, Any]:
        """Return all settings as JSON-compatible values."""
        result: dict[str, Any] = {}
        for item in fields(self):
            value = getattr(self, item.name)
            if isinstance(value, (GuardMode, Severity)):
                value = value.value
            elif isinstance(value, tuple):
                value = list(value)
            elif isinstance(value, Mapping):
                value = {rule: Severity(level).value for rule, level in value.items()}
            result[item.name] = value
        return result


POLICY_FIELDS = frozenset(item.name for item in fields(XComPolicy))


def check_names(options: Iterable[str]) -> None:
    """Raise an error for options that do not exist."""
    unknown = sorted(set(options) - POLICY_FIELDS)
    if unknown:
        raise XComConfigurationError(f"unknown policy option: {', '.join(unknown)}")


def _strings(name: str, value: Any) -> tuple[str, ...]:
    if isinstance(value, str) or not isinstance(value, Iterable):
        raise XComConfigurationError(f"{name} must be a list of strings")
    result = tuple(value)
    if not all(isinstance(item, str) for item in result):
        raise XComConfigurationError(f"{name} must be a list of strings")
    return result


def _choice(kind: Any, value: Any, name: str) -> Any:
    try:
        text = value.lower() if kind is GuardMode else value.upper()
        return kind(text)
    except (AttributeError, ValueError):
        allowed = ", ".join(item.value for item in kind)
        raise XComConfigurationError(f"{name} must be one of: {allowed}") from None


class Policies:
    """Presets. The thresholds are recommendations of this package, not Airflow limits."""

    @staticmethod
    def default() -> XComPolicy:
        """General-purpose validation: 48 KiB, warnings only."""
        return XComPolicy()

    @staticmethod
    def strict() -> XComPolicy:
        """Enforce conservative limits and treat credentials as errors."""
        return XComPolicy(
            max_bytes=32 * 1024,
            max_collection_items=1_000,
            max_string_bytes=8 * 1024,
            max_binary_bytes=8 * 1024,
            detect_secret_values=True,
            fail_rules=("XCOM_POTENTIAL_SECRET",),
            mode=GuardMode.STRICT,
        )

    @staticmethod
    def development() -> XComPolicy:
        """Early warnings while a DAG is written. Never blocks."""
        return XComPolicy(warning_bytes=8 * 1024, detect_secret_values=True, mode=GuardMode.WARN)

    @staticmethod
    def metadata_only() -> XComPolicy:
        """Only small identifiers and references."""
        return XComPolicy(
            max_bytes=4 * 1024,
            max_depth=5,
            max_collection_items=100,
            max_string_bytes=2 * 1024,
            max_binary_bytes=1024,
            mode=GuardMode.STRICT,
        )

    @staticmethod
    def object_storage(
        threshold: int | str = "1MiB", max_offloaded_bytes: int | str = "100MiB"
    ) -> XComPolicy:
        """For a backend that moves values from ``threshold`` upwards to object storage.

        ``threshold`` must match the setting of the backend. ``detect_backend()`` reads it from
        the Airflow configuration.
        """
        limit = parse_size(threshold, name="threshold")
        largest = parse_size(max_offloaded_bytes, name="max_offloaded_bytes")
        return XComPolicy(
            max_bytes=max(limit, 1),
            warning_bytes=max(limit, 1),
            offload_threshold_bytes=limit,
            max_offloaded_bytes=largest,
            max_inspection_bytes=max(limit, largest, 32 * 1024**2),
            max_collection_items=1_000_000,
            max_string_bytes=largest,
            max_nodes=5_000_000,
        )


PRESETS = {
    "default": Policies.default,
    "strict": Policies.strict,
    "development": Policies.development,
    "metadata_only": Policies.metadata_only,
    "object_storage": Policies.object_storage,
}
PRESET_PURPOSES = {
    "default": "General-purpose validation",
    "strict": "Enforce conservative payload limits",
    "development": "Early warnings while a DAG is written",
    "metadata_only": "Only small identifiers and references",
    "object_storage": "Backend that moves large values to object storage",
}


def preset(name: str) -> XComPolicy:
    """Return the preset called ``name``."""
    factory = PRESETS.get(name.replace("-", "_"))
    if factory is None:
        raise XComConfigurationError(
            f"unknown policy {name[:40]!r}. Available: {', '.join(PRESETS)}"
        )
    return factory()
