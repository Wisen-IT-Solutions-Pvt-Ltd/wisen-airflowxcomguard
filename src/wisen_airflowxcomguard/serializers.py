"""Serialization strategies."""

from __future__ import annotations

import importlib
import json
from functools import lru_cache
from typing import Any, Protocol, runtime_checkable

from .enums import MeasurementType
from .exceptions import XComConfigurationError
from .models import SerializationResult
from .policy import XComPolicy
from .redaction import class_names
from .secrets import SecretDetector
from .walker import MISSING, OPAQUE, Profile, Walker, WalkResult, static_attribute


@runtime_checkable
class SerializationStrategy(Protocol):
    """Interface for custom strategies.

    ``inspect`` returns the size the value has after serialization. It should stop when the size
    exceeds ``max_bytes`` and then return ``truncated=True`` with the size so far. An exception is
    reported as a serialization failure; only its type appears in the report.
    """

    @property
    def name(self) -> str:
        """Name shown in reports."""
        ...

    def inspect(self, value: object, *, max_bytes: int) -> SerializationResult:
        """Serialize ``value``, or calculate its size."""
        ...


class _WalkerStrategy:
    """Base of the built-in strategies, which calculate the size during the traversal."""

    name = ""

    def profile(self) -> Profile:
        """Return the description of the format."""
        raise NotImplementedError

    def inspect(self, value: object, *, max_bytes: int) -> SerializationResult:
        """Calculate the serialized size of ``value`` without creating the text."""
        limit = max(max_bytes, 1)
        policy = XComPolicy(
            max_bytes=limit, max_inspection_bytes=limit, max_depth=900, detect_secrets=False
        )
        return to_result(
            Walker(policy, self.profile(), SecretDetector(policy)).walk(value), self.name
        )


def to_result(walk: WalkResult, strategy: str) -> SerializationResult:
    """Translate the outcome of a traversal."""
    incomplete = walk.failed or not walk.complete
    if incomplete:
        known = walk.size > 0
        measurement = MeasurementType.BOUNDED if known else MeasurementType.UNAVAILABLE
    else:
        known = True
        measurement = MeasurementType.ESTIMATED if walk.estimated else MeasurementType.MEASURED
    return SerializationResult(
        strategy=strategy,
        success=False if walk.failed else (True if walk.complete else None),
        size_bytes=walk.size if known else None,
        measurement=measurement,
        truncated=walk.truncated,
        error_type="SerializationError" if walk.failed else None,
        error_message="The payload contains values that cannot be serialized."
        if walk.failed
        else None,
    )


class JsonSerializer(_WalkerStrategy):
    """Standard JSON, as written by ``json.dumps``.

    The defaults produce the same bytes as ``json.dumps(value)`` and as Airflow's default backend
    for payloads that consist of JSON types. NaN and infinity are not part of the JSON standard and
    are rejected unless ``allow_nan`` is set.
    """

    name = "json"

    def __init__(
        self, *, ensure_ascii: bool = True, compact: bool = False, allow_nan: bool = False
    ) -> None:
        self._profile = Profile(
            name=self.name,
            allow_nan=allow_nan,
            ascii_only=ensure_ascii,
            item_separator=1 if compact else 2,
            key_separator=1 if compact else 2,
        )

    def profile(self) -> Profile:
        """Return the description of the format."""
        return self._profile


_NUMPY_SCALARS = (
    *("int8", "int16", "int32", "int64", "uint8", "uint16", "uint32", "uint64"),
    *("float16", "float32", "float64", "complex64", "complex128", "bool", "bool_"),
)
# Sizes of the JSON that Airflow 2.10 to 3.4 store for types that are not plain JSON. They are only
# used, and reported as an estimate, when Airflow itself is not available to serialize the value.
_LEAF_SIZES = {
    "datetime.datetime": 226,
    "datetime.date": 78,
    "datetime.timedelta": 78,
    "decimal.Decimal": 73,
    "uuid.UUID": 100,
    "pendulum.datetime.DateTime": 226,
    "pendulum.date.Date": 78,
    "pendulum.tz.timezone.FixedTimezone": 100,
    "pendulum.tz.timezone.Timezone": 100,
    "zoneinfo.ZoneInfo": 90,
    **{f"numpy.{name}": 70 for name in _NUMPY_SCALARS},
}
_NOT_IN_VERSION_2 = frozenset({"uuid.UUID", "pendulum.date.Date"})
# Types with a serializer in Airflow that loads or converts a whole data set.
_HEAVY = frozenset(
    {
        "pandas.DataFrame",
        "pandas.core.frame.DataFrame",
        "deltalake.table.DeltaTable",
        "pyiceberg.table.Table",
        "kubernetes.client.models.v1_resource_requirements.V1ResourceRequirements",
        "kubernetes.client.models.v1_pod.V1Pod",
        "airflow.sdk.execution_time.lazy_sequence.LazyXComSequence",
        "airflow.models.xcom.LazyXComSelectSequence",
    }
)
_MAX_HOOK_BYTES = 256 * 1024**2


@lru_cache(maxsize=1)
def airflow_version() -> str | None:
    """Return the version of the installed Airflow without importing it."""
    from importlib import metadata

    for name in ("apache-airflow-core", "apache-airflow"):
        try:
            return metadata.version(name)
        except metadata.PackageNotFoundError:
            continue
    try:  # a worker image may contain only the Task SDK, which belongs to Airflow 3
        metadata.version("apache-airflow-task-sdk")
    except metadata.PackageNotFoundError:
        return None
    return "3"


@lru_cache(maxsize=1)
def _airflow_serialize() -> Any:
    """Return Airflow's own ``serialize`` function, or ``None`` if it cannot be imported."""
    if airflow_version() is None:
        return None
    for name in ("airflow.sdk.serde", "airflow.serialization.serde"):
        try:
            return importlib.import_module(name).serialize
        except Exception:  # noqa: S112  Airflow fails in many ways on an unsupported platform
            continue
    return None


class AirflowSerializer(_WalkerStrategy):
    """The rules of Airflow's default XCom serialization for version 2 or 3.

    Besides JSON it accepts tuples, sets, dates, ``Decimal``, NumPy numbers, dataclasses and attrs
    objects. If Airflow is installed, such single values are passed to its own serializers, so the
    size is exact. Without Airflow it is an estimate.

    Objects with their own ``serialize`` method, Pydantic models and DataFrames are not
    serialized, because that runs application code or converts the whole data set. Their size is
    reported as unknown. ``run_custom_serializers=True`` measures them as well: Airflow's
    ``serialize`` is called, which **executes code of the objects**, and creates the complete
    result in memory.
    """

    name = "airflow"

    def __init__(
        self, *, major_version: int | None = None, run_custom_serializers: bool = False
    ) -> None:
        installed = airflow_version()
        if major_version is None:
            major_version = 2 if installed and installed.startswith("2.") else 3
        if major_version not in (2, 3):
            raise XComConfigurationError("major_version must be 2 or 3")
        self.major_version = major_version
        self.run_custom_serializers = run_custom_serializers
        self._same_version = installed is not None and installed.startswith(str(major_version))

    def profile(self) -> Profile:
        """Return the description of the format."""
        return Profile(
            name=self.name,
            serde=str(self.major_version),
            allow_nan=True,
            encode_leaf=self._encode_leaf,
        )

    def _encode_leaf(self, qualified_name: str, value: Any) -> Any:
        """Measure a value that is not a container, see ``Profile.encode_leaf``."""
        cls = type(value)
        custom = qualified_name in _HEAVY or (
            qualified_name not in _LEAF_SIZES and _has_own_serializer(cls)
        )
        if custom and not self.run_custom_serializers:
            return OPAQUE
        if not custom and qualified_name not in _LEAF_SIZES:
            return None
        serialize = _airflow_serialize() if self._same_version else None
        if serialize is None:
            if custom:
                return OPAQUE
            if self.major_version == 2 and qualified_name in _NOT_IN_VERSION_2:
                return None
            return _LEAF_SIZES[qualified_name], False
        try:
            encoded = serialize(value)
            size = 0
            for part in json.JSONEncoder().iterencode(encoded):
                size += len(part)
                if size > _MAX_HOOK_BYTES:
                    return OPAQUE
        except Exception:  # an unsupported type, a missing library or an error in custom code
            return None
        return size, True


def _has_own_serializer(cls: type) -> bool:
    return static_attribute(cls, "serialize") is not MISSING or any(
        class_names(base) == ("pydantic.main", "BaseModel")
        for base in type.__dict__["__mro__"].__get__(cls)
    )


def get_serializer(name: str) -> SerializationStrategy:
    """Return the built-in strategy ``auto``, ``json`` or ``airflow``.

    ``auto`` is ``airflow`` where Airflow is installed and ``json`` elsewhere.
    """
    if name == "auto":
        name = "airflow" if airflow_version() else "json"
    if name == "json":
        return JsonSerializer()
    if name == "airflow":
        return AirflowSerializer()
    raise XComConfigurationError("serializer must be one of: auto, json, airflow")
