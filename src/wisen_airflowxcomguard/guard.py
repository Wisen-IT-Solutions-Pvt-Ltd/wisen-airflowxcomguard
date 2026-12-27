"""The guard: inspection and enforcement."""

from __future__ import annotations

import logging
import os
from collections.abc import Iterable
from dataclasses import replace
from typing import Any

from .config import resolve_settings
from .enums import GuardMode, Severity, ValidationStatus
from .exceptions import (
    XComConfigurationError,
    XComInspectionLimitError,
    XComPayloadTooLargeError,
    XComPolicyViolation,
    XComSensitiveDataError,
    XComSerializationError,
    XComUnsupportedTypeError,
)
from .models import (
    Finding,
    InspectionContext,
    InspectionReport,
    Observation,
    PayloadContributor,
    PayloadMetrics,
    SerializationResult,
    is_blocking,
)
from .policy import XComPolicy
from .redaction import clean_text, format_path, type_name
from .rules import BUILTIN_RULES, RULE_ERROR, RULE_PURPOSES, XComRule, recommend
from .secrets import SecretDetector
from .serializers import SerializationStrategy, _WalkerStrategy, get_serializer, to_result
from .walker import SERIALIZATION_KINDS, Profile, Walker, WalkResult

logger = logging.getLogger("wisen_airflowxcomguard")

_EXCEPTIONS: dict[str, type[XComPolicyViolation]] = {
    "XCOM_PAYLOAD_TOO_LARGE": XComPayloadTooLargeError,
    "XCOM_PAYLOAD_WARNING": XComPayloadTooLargeError,
    "XCOM_LARGE_STRING": XComPayloadTooLargeError,
    "XCOM_LARGE_BINARY": XComPayloadTooLargeError,
    "XCOM_LARGE_COLLECTION": XComPayloadTooLargeError,
    "XCOM_SERIALIZATION_FAILED": XComSerializationError,
    "XCOM_CIRCULAR_REFERENCE": XComSerializationError,
    "XCOM_INVALID_DICTIONARY_KEY": XComSerializationError,
    "XCOM_NON_FINITE_NUMBER": XComSerializationError,
    "XCOM_UNSUPPORTED_TYPE": XComUnsupportedTypeError,
    "XCOM_GENERATOR_DETECTED": XComUnsupportedTypeError,
    "XCOM_FILE_HANDLE_DETECTED": XComUnsupportedTypeError,
    "XCOM_POTENTIAL_SECRET": XComSensitiveDataError,
    "XCOM_MAX_DEPTH_EXCEEDED": XComInspectionLimitError,
    "XCOM_INSPECTION_TRUNCATED": XComInspectionLimitError,
    "XCOM_SIZE_UNKNOWN": XComInspectionLimitError,
}


class XComGuard:
    """Inspect values before they are pushed to XCom.

    Either pass a ``policy``, or single options of ``XComPolicy`` such as ``max_bytes`` and
    ``mode``. In the second case, options that are not given come from ``XCOMGUARD_*`` environment
    variables, the file in ``config`` or ``XCOMGUARD_CONFIG``, and the defaults, in this order.

    ``serializer`` is ``"auto"`` (Airflow's rules where Airflow is installed, JSON elsewhere),
    ``"json"``, ``"airflow"`` or an object with a ``SerializationStrategy`` interface.
    ``on_rule_error`` decides whether an exception in a custom rule is reported as a finding
    (``"report"``) or raised (``"raise"``).
    """

    def __init__(
        self,
        policy: XComPolicy | None = None,
        *,
        serializer: str | SerializationStrategy | None = None,
        rules: Iterable[XComRule] = (),
        config: str | os.PathLike[str] | None = None,
        on_rule_error: str = "report",
        **options: Any,
    ) -> None:
        if policy is None:
            if isinstance(serializer, str):
                options["serializer"] = serializer
            policy, name = resolve_settings(options, config=config)
        else:
            if not isinstance(policy, XComPolicy):
                raise XComConfigurationError("policy must be an XComPolicy")
            if config is not None:
                raise XComConfigurationError("use either policy or config, not both")
            policy = policy.with_overrides(**options) if options else policy
            name = serializer if isinstance(serializer, str) else "auto"
        if on_rule_error not in ("report", "raise"):
            raise XComConfigurationError("on_rule_error must be 'report' or 'raise'")
        self.policy = policy
        self.serializer: SerializationStrategy = (
            get_serializer(name)
            if serializer is None or isinstance(serializer, str)
            else serializer
        )
        if not callable(getattr(self.serializer, "inspect", None)):
            raise XComConfigurationError("serializer must have an inspect() method")
        self._on_rule_error = on_rule_error
        self._custom_rules: list[XComRule] = []
        for rule in rules:
            self.register_rule(rule)
        self._check_rule_names()

    @property
    def mode(self) -> GuardMode:
        """Mode of the policy."""
        return GuardMode(self.policy.mode)

    def register_rule(self, rule: XComRule) -> None:
        """Add a custom rule. Its ``rule_id`` must not be in use."""
        rule_id = getattr(rule, "rule_id", None)
        if not isinstance(rule_id, str) or not rule_id:
            raise XComConfigurationError("a rule needs a rule_id")
        if not callable(getattr(rule, "evaluate", None)):
            raise XComConfigurationError(f"rule {rule_id} needs an evaluate() method")
        if rule_id in RULE_PURPOSES or any(item.rule_id == rule_id for item in self._custom_rules):
            raise XComConfigurationError(f"rule {rule_id} exists already")
        self._custom_rules.append(rule)

    def _check_rule_names(self) -> None:
        """Reject misspelled rule IDs, but allow names that a later rule may bring."""
        policy = self.policy
        names = {*(policy.enabled_rules or ()), *policy.disabled_rules, *policy.severities}
        names |= set(policy.fail_rules)
        unknown = sorted(name for name in names - set(RULE_PURPOSES) if name.startswith("XCOM_"))
        if unknown:
            raise XComConfigurationError(f"unknown rule: {', '.join(unknown)}")

    # -- inspection --------------------------------------------------------------------------

    def inspect(self, value: object, *, multiple_outputs: bool = False) -> InspectionReport:
        """Inspect ``value`` and return a report. Never raises for a policy violation.

        ``multiple_outputs`` also calculates the volume of a TaskFlow task that stores every value
        of its dictionary as a separate XCom.
        """
        walk, result = self._walk(value, multiple_outputs)
        metrics = _metrics(walk)
        extra: list[Observation] = []
        if multiple_outputs and issubclass(type(value), dict) and result.size_bytes is not None:
            total = result.size_bytes + sum(walk.child_sizes.values())
            metrics = replace(metrics, aggregate_bytes=total)
            if total > self.policy.max_limit >= result.size_bytes:
                extra.append(
                    Observation(
                        "aggregate",
                        "$",
                        type_name(type(value)),
                        {
                            "size": total,
                            "limit": self.policy.max_limit,
                            "reason": "outputs",
                            "entries": len(walk.child_sizes) + 1,
                        },
                    )
                )
        return self._report(value, walk, result, metrics, extra)

    def inspect_mapping(
        self, values: object, *, estimated_output_bytes_per_task: int | None = None
    ) -> InspectionReport:
        """Inspect the input of ``expand()`` and project the volume of the mapped tasks.

        The projection assumes that every mapped task stores one XCom of the estimated size. It is
        not a statement about data that exists.
        """
        estimate = estimated_output_bytes_per_task
        if estimate is not None and (
            isinstance(estimate, bool) or not isinstance(estimate, int) or estimate < 0
        ):
            raise XComConfigurationError(
                "estimated_output_bytes_per_task must be a number of bytes"
            )
        walk, result = self._walk(values, False)
        cls = type(values)
        items: int | None = None
        for base in (dict, list, tuple, set, frozenset):
            if issubclass(cls, base):
                items = base.__len__(values)  # type: ignore[arg-type]
        name = type_name(cls)
        extra = []
        total = None
        if items is not None:
            if items > self.policy.max_mapping_items:
                details = {"items": items, "limit": self.policy.max_mapping_items}
                extra.append(Observation("mapping", "$", name, details))
            if estimate is not None:
                total = items * estimate
                limit = int(self.policy.max_aggregate_bytes)
                if total > limit:
                    projected = {"size": total, "limit": limit, "reason": "mapping"}
                    extra.append(Observation("aggregate", "$", name, projected))
        metrics = replace(_metrics(walk), mapping_items=items, aggregate_bytes=total)
        return self._report(values, walk, result, metrics, extra)

    def _walk(self, value: object, children: bool) -> tuple[WalkResult, SerializationResult]:
        secrets = SecretDetector(self.policy)
        strategy = self.serializer
        if isinstance(strategy, _WalkerStrategy):
            walk = Walker(self.policy, strategy.profile(), secrets, collect_children=children).walk(
                value
            )
            return walk, to_result(walk, strategy.name)
        # A custom strategy decides about types and size. The traversal finds everything else.
        profile = Profile(name="structure", allow_nan=True)
        walk = Walker(self.policy, profile, secrets, collect_children=children).walk(value)
        return walk, self._run_strategy(strategy, value)

    def _run_strategy(self, strategy: SerializationStrategy, value: object) -> SerializationResult:
        name = clean_text(str(getattr(strategy, "name", "custom")), 60)
        try:
            result = strategy.inspect(value, max_bytes=int(self.policy.max_inspection_bytes))
        except Exception as error:
            # The message of the exception could quote the payload.
            return SerializationResult(
                strategy=name,
                success=False,
                error_type=type_name(type(error)),
                error_message="The serializer raised an exception.",
            )
        if not isinstance(result, SerializationResult):
            raise XComConfigurationError(f"serializer {name} must return a SerializationResult")
        return result

    def _report(
        self,
        value: object,
        walk: WalkResult,
        result: SerializationResult,
        metrics: PayloadMetrics,
        extra: list[Observation],
    ) -> InspectionReport:
        policy = self.policy
        observations, totals = [*walk.observations, *extra], dict(walk.totals)
        complete = walk.complete
        if not isinstance(self.serializer, _WalkerStrategy):
            complete = not walk.truncated and not result.truncated and result.success is not None
            if result.success is not False:
                observations = [x for x in observations if x.kind not in SERIALIZATION_KINDS]
                totals = {k: n for k, n in totals.items() if k not in SERIALIZATION_KINDS}
        for item in extra:
            totals[item.kind] = totals.get(item.kind, 0) + 1
        size = result.size_bytes
        threshold = policy.offload_threshold_bytes
        offloaded = threshold is not None and size is not None and size >= int(threshold)
        context = InspectionContext(
            value=value,
            payload_type=type_name(type(value)),
            policy=policy,
            serialization=result,
            metrics=metrics,
            observations=tuple(observations),
            totals=totals,
            offloaded=offloaded,
        )
        findings = self._evaluate(context)
        if any(is_blocking(item, policy) for item in findings):
            status = ValidationStatus.INVALID
        elif not complete or (size is None and result.success is not False):
            status = ValidationStatus.INCOMPLETE
        elif any(item.severity is not Severity.INFO for item in findings):
            status = ValidationStatus.WARNING
        else:
            status = ValidationStatus.VALID
        return InspectionReport(
            status=status,
            payload_type=context.payload_type,
            serialization=result,
            metrics=metrics,
            findings=tuple(findings),
            policy=policy,
            inspection_complete=complete,
            offloaded=offloaded,
            contributors=_contributors(walk),
        )

    def _evaluate(self, context: InspectionContext) -> list[Finding]:
        policy = self.policy
        findings: list[Finding] = []
        for rule in (*BUILTIN_RULES, *self._custom_rules):
            rule_id = rule.rule_id
            if rule_id in policy.disabled_rules:
                continue
            if policy.enabled_rules is not None and rule_id not in policy.enabled_rules:
                continue
            try:
                found = list(rule.evaluate(context))
                if not all(isinstance(item, Finding) for item in found):
                    raise TypeError("evaluate() must return Finding objects")
            except Exception as error:
                if self._on_rule_error == "raise":
                    raise
                message = f"Rule {clean_text(rule_id, 80)} failed: {type_name(type(error))}."
                found = [Finding(RULE_ERROR, Severity.WARNING, "$", message, recommend("fix_rule"))]
            findings.extend(self._adjust(item, context) for item in found)
        findings.sort(key=lambda item: -item.severity.rank)  # stable, so rules keep their order
        return findings

    def _adjust(self, finding: Finding, context: InspectionContext) -> Finding:
        level = self.policy.severities.get(finding.rule_id)
        if level is not None:
            return replace(finding, severity=Severity(level))
        # A problem that the serializer survives is less serious than one it does not.
        if finding.rule_id == "XCOM_INVALID_DICTIONARY_KEY":
            if finding.details.get("converted_to_text"):
                return replace(finding, severity=Severity.WARNING)
        elif (
            finding.rule_id == "XCOM_NON_FINITE_NUMBER"
            and context.serialization.success is False
            and context.serialization.strategy == "json"
        ):
            return replace(finding, severity=Severity.ERROR)
        return finding

    # -- enforcement -------------------------------------------------------------------------

    def validate(self, value: object, *, multiple_outputs: bool = False) -> InspectionReport:
        """Inspect ``value`` and apply the mode.

        ``observe`` only returns the report, ``warn`` also logs the findings, and ``strict`` raises
        an ``XComPolicyViolation`` if the policy is violated.
        """
        return self.enforce(self.inspect(value, multiple_outputs=multiple_outputs))

    def enforce(self, report: InspectionReport, *, label: str = "") -> InspectionReport:
        """Apply the mode to an existing report. ``label`` names the value in messages."""
        if self.mode is GuardMode.OBSERVE:
            return report
        where = f" ({clean_text(label, 200)})" if label else ""
        if self.mode is GuardMode.STRICT and report.should_block:
            raise violation(report, where)
        for finding in report.findings:
            if finding.severity is not Severity.INFO:
                logger.warning(
                    "XCom guard%s: %s at %s: %s %s",
                    where,
                    finding.rule_id,
                    finding.path,
                    finding.message,
                    finding.recommendation.text,
                )
        return report


def violation(report: InspectionReport, where: str = "") -> XComPolicyViolation:
    """Create the exception for a report that violates the policy."""
    blocking = report.blocking_findings
    if not blocking:
        findings = [item for item in report.findings if item.rule_id in _EXCEPTIONS]
        reason = findings[0].message if findings else "Part of the payload was not inspected."
        text = f"The XCom payload{where} could not be inspected completely: {reason}"
        return XComInspectionLimitError(text, report)
    first = blocking[0]
    more = f" ({len(blocking) - 1} more)" if len(blocking) > 1 else ""
    kind = _EXCEPTIONS.get(first.rule_id, XComPolicyViolation)
    return kind(
        f"The XCom payload{where} violates the policy: {first.rule_id} at {first.path}{more}. "
        f"{first.message} {first.recommendation.text}",
        report,
    )


def _metrics(walk: WalkResult) -> PayloadMetrics:
    return PayloadMetrics(
        nodes=walk.nodes,
        depth=walk.depth,
        largest_collection=walk.largest_collection,
        binary_bytes=walk.binary_bytes,
    )


def _contributors(walk: WalkResult) -> tuple[PayloadContributor, ...]:
    total = walk.size
    return tuple(
        PayloadContributor(
            path=format_path(path),
            kind=kind,
            size_bytes=size,
            percent=0.0 if kind == "binary" or not total else round(100 * size / total, 1),
            direct=direct,
        )
        for size, _, path, kind, direct in walk.contributors
        if path is not None
    )


def assert_xcom_safe(value: object, guard: XComGuard | None = None, **options: Any) -> None:
    """Fail a test with the full report if ``value`` violates the policy.

    Meant for unit tests of DAGs: ``assert_xcom_safe(my_task.function(), max_bytes="16KiB")``.
    """
    if guard is not None and options:
        raise XComConfigurationError("use either guard or options, not both")
    report = (guard or XComGuard(**options)).inspect(value)
    if not report.is_valid:
        raise AssertionError(f"The value is not safe for XCom.\n\n{report.to_text()}")


__all__ = ["XComGuard", "assert_xcom_safe", "violation"]
