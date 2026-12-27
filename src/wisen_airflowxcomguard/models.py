"""Data classes for results. They never contain payload values."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any, NamedTuple

from .enums import GuardMode, MeasurementType, Severity, ValidationStatus
from .policy import XComPolicy

SCHEMA_VERSION = "1.0"


class Recommendation(NamedTuple):
    """What to do about a finding."""

    action: str
    """Short, stable identifier such as ``store_externally``."""
    text: str


@dataclass(frozen=True)
class Finding:
    """One problem at one place."""

    rule_id: str
    severity: Severity
    path: str
    message: str
    recommendation: Recommendation
    object_type: str | None = None
    details: Mapping[str, Any] = field(default_factory=dict)
    """Numbers and names such as ``items`` or ``limit``."""
    heuristic: bool = False
    """The finding is a guess that can be wrong, for example a suspicious field name."""

    def to_dict(self) -> dict[str, Any]:
        """Return the finding as JSON-compatible values."""
        result: dict[str, Any] = {
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "path": self.path,
            "message": self.message,
            "recommendation": self.recommendation.text,
            "action": self.recommendation.action,
        }
        if self.object_type:
            result["object_type"] = self.object_type
        if self.details:
            result["details"] = dict(self.details)
        if self.heuristic:
            result["heuristic"] = True
        return result


@dataclass(frozen=True)
class SerializationResult:
    """What a serialization strategy found out about a payload."""

    strategy: str
    success: bool | None
    """``None`` if unknown, because the inspection was not complete."""
    size_bytes: int | None = None
    measurement: MeasurementType = MeasurementType.UNAVAILABLE
    truncated: bool = False
    error_type: str | None = None
    error_message: str | None = None
    """Must not contain payload values."""

    def to_dict(self) -> dict[str, Any]:
        """Return the result as JSON-compatible values."""
        return {
            "strategy": self.strategy,
            "success": self.success,
            "size_bytes": self.size_bytes,
            "measurement_type": self.measurement.value,
            "truncated": self.truncated,
            "error_type": self.error_type,
            "error_message": self.error_message,
        }


@dataclass(frozen=True)
class PayloadContributor:
    """A part of the payload and the size of its serialized form."""

    path: str
    kind: str
    """``object``, ``array``, ``string``, ``binary`` or ``other``."""
    size_bytes: int
    percent: float
    direct: bool
    """Whether it is a direct child of the payload. A nested part is also counted in its parent."""

    def to_dict(self) -> dict[str, Any]:
        """Return the contributor as JSON-compatible values."""
        return {
            "path": self.path,
            "kind": self.kind,
            "size_bytes": self.size_bytes,
            "percent": self.percent,
            "direct": self.direct,
        }


@dataclass(frozen=True)
class PayloadMetrics:
    """Structure of the payload."""

    nodes: int = 0
    """Number of inspected values."""
    depth: int = 0
    """Deepest nesting of containers that was seen."""
    largest_collection: int = 0
    binary_bytes: int = 0
    """In-memory size of all binary objects. It is not part of the serialized size."""
    aggregate_bytes: int | None = None
    """Volume of all XComs of a ``multiple_outputs`` task, or the projection for a mapped task."""
    mapping_items: int | None = None

    def to_dict(self) -> dict[str, Any]:
        """Return the metrics as JSON-compatible values."""
        return {
            "nodes": self.nodes,
            "depth": self.depth,
            "largest_collection": self.largest_collection,
            "binary_bytes": self.binary_bytes,
            "aggregate_bytes": self.aggregate_bytes,
            "mapping_items": self.mapping_items,
        }


@dataclass(frozen=True)
class Observation:
    """A fact recorded while the payload was traversed. Rules turn observations into findings."""

    kind: str
    path: str
    object_type: str
    details: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class InspectionContext:
    """Everything a rule can use. The payload is traversed only once, before the rules run."""

    value: object = field(repr=False)
    """The payload itself. Do not copy values from it into a finding."""
    payload_type: str
    policy: XComPolicy
    serialization: SerializationResult
    metrics: PayloadMetrics
    observations: tuple[Observation, ...]
    totals: Mapping[str, int]
    """Occurrences per kind, including those beyond the recorded observations."""
    offloaded: bool = False
    """Whether the backend is expected to keep the value in object storage."""

    def of_kind(self, *kinds: str) -> list[Observation]:
        """Return the observations of these kinds in payload order."""
        return [item for item in self.observations if item.kind in kinds]


@dataclass(frozen=True)
class InspectionReport:
    """Result of an inspection."""

    status: ValidationStatus
    payload_type: str
    serialization: SerializationResult
    metrics: PayloadMetrics
    findings: tuple[Finding, ...]
    policy: XComPolicy
    inspection_complete: bool
    offloaded: bool = False
    contributors: tuple[PayloadContributor, ...] = ()

    @property
    def is_valid(self) -> bool:
        """Whether nothing blocking was found and the payload was inspected completely."""
        return self.status in (ValidationStatus.VALID, ValidationStatus.WARNING)

    @property
    def size_bytes(self) -> int | None:
        """Serialized size. See ``measurement_type`` for how far it can be trusted."""
        return self.serialization.size_bytes

    @property
    def measurement_type(self) -> MeasurementType:
        """How ``size_bytes`` was obtained."""
        return self.serialization.measurement

    @property
    def size_limit(self) -> int | None:
        """The maximum that applies to this payload."""
        if self.offloaded:
            limit = self.policy.max_offloaded_bytes
            return None if limit is None else int(limit)
        return self.policy.max_limit

    @property
    def percent_of_limit(self) -> float | None:
        """Size as a percentage of ``size_limit``."""
        if self.size_bytes is None or not self.size_limit:
            return None
        return round(100 * self.size_bytes / self.size_limit, 1)

    @property
    def blocking_findings(self) -> tuple[Finding, ...]:
        """The findings that violate the policy."""
        return tuple(item for item in self.findings if is_blocking(item, self.policy))

    @property
    def should_block(self) -> bool:
        """Whether strict mode rejects the payload."""
        return self.status is ValidationStatus.INVALID or (
            self.status is ValidationStatus.INCOMPLETE and self.policy.fail_on_incomplete
        )

    @property
    def mode(self) -> GuardMode:
        """Mode of the policy."""
        return GuardMode(self.policy.mode)

    def top_contributors(
        self, top: int = 10, *, kind: str | None = None, nested: bool = False
    ) -> list[PayloadContributor]:
        """Return the largest parts, by default the direct fields of the payload.

        ``kind`` limits the result to ``object``, ``array``, ``string`` or ``binary``.
        ``nested`` also includes parts inside other parts. Only the largest parts are kept.
        """
        return [
            item
            for item in self.contributors
            if (nested or item.direct) and (kind is None or item.kind == kind)
        ][: max(top, 0)]

    def to_dict(self) -> dict[str, Any]:
        """Return the report as JSON-compatible values."""
        return {
            "schema_version": SCHEMA_VERSION,
            "status": self.status.value,
            "is_valid": self.is_valid,
            "mode": self.mode.value,
            "payload_type": self.payload_type,
            "serializer": self.serialization.strategy,
            "measurement_type": self.measurement_type.value,
            "size_bytes": self.size_bytes,
            "warning_bytes": self.policy.warning_limit,
            "max_bytes": self.policy.max_limit,
            "percent_of_limit": self.percent_of_limit,
            "offloaded": self.offloaded,
            "inspection_complete": self.inspection_complete,
            "serialization": self.serialization.to_dict(),
            "metrics": self.metrics.to_dict(),
            "findings": [item.to_dict() for item in self.findings],
            "contributors": [item.to_dict() for item in self.contributors],
        }

    def to_json(self, *, indent: int | None = 2) -> str:
        """Return the report as JSON text."""
        from .formatters import to_json

        return to_json(self, indent=indent)

    def to_text(self) -> str:
        """Return the report as plain text."""
        from .formatters import report_text

        return report_text(self)

    def to_markdown(self) -> str:
        """Return the report as Markdown."""
        from .formatters import report_markdown

        return report_markdown(self)

    def breakdown(self, top: int = 10, *, kind: str | None = None, nested: bool = False) -> str:
        """Return a table of the largest parts. The options are those of ``top_contributors``."""
        from .formatters import breakdown_text

        return breakdown_text(self, top, kind=kind, nested=nested)


def is_blocking(finding: Finding, policy: XComPolicy) -> bool:
    """Return whether ``policy`` treats ``finding`` as a violation."""
    return (
        finding.severity.rank >= Severity(policy.fail_on).rank
        or finding.rule_id in policy.fail_rules
    )
