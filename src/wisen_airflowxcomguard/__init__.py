"""Inspect and validate Apache Airflow XCom payloads before they are pushed.

from wisen_airflowxcomguard import XComGuard

report = XComGuard(max_bytes="48KiB").inspect({"status": "processed"})
print(report.is_valid, report.size_bytes)
"""

from ._version import __version__
from .audit import AuditFinding, AuditReport, XComAuditor, XComEntry, audit_entries, parse_snapshot
from .enums import GuardMode, MeasurementType, Severity, ValidationStatus
from .exceptions import (
    XComAuditConnectionError,
    XComAuditError,
    XComConfigurationError,
    XComGuardError,
    XComInspectionLimitError,
    XComPayloadTooLargeError,
    XComPolicyViolation,
    XComSensitiveDataError,
    XComSerializationError,
    XComUnsupportedTypeError,
)
from .guard import XComGuard, assert_xcom_safe
from .integrations import (
    BackendInfo,
    detect_backend,
    guard_xcom,
    guard_xcom_backend,
    safe_xcom_push,
)
from .models import (
    Finding,
    InspectionContext,
    InspectionReport,
    Observation,
    PayloadContributor,
    PayloadMetrics,
    Recommendation,
    SerializationResult,
)
from .policy import Policies, XComPolicy
from .redaction import redact_uri
from .references import XComReference
from .rules import XComRule
from .serializers import AirflowSerializer, JsonSerializer, SerializationStrategy
from .sizes import format_size, parse_size

__all__ = [
    "AirflowSerializer",
    "AuditFinding",
    "AuditReport",
    "BackendInfo",
    "Finding",
    "GuardMode",
    "InspectionContext",
    "InspectionReport",
    "JsonSerializer",
    "MeasurementType",
    "Observation",
    "PayloadContributor",
    "PayloadMetrics",
    "Policies",
    "Recommendation",
    "SerializationResult",
    "SerializationStrategy",
    "Severity",
    "ValidationStatus",
    "XComAuditConnectionError",
    "XComAuditError",
    "XComAuditor",
    "XComConfigurationError",
    "XComEntry",
    "XComGuard",
    "XComGuardError",
    "XComInspectionLimitError",
    "XComPayloadTooLargeError",
    "XComPolicy",
    "XComPolicyViolation",
    "XComReference",
    "XComRule",
    "XComSensitiveDataError",
    "XComSerializationError",
    "XComUnsupportedTypeError",
    "__version__",
    "assert_xcom_safe",
    "audit_entries",
    "detect_backend",
    "format_size",
    "guard_xcom",
    "guard_xcom_backend",
    "parse_size",
    "parse_snapshot",
    "redact_uri",
    "safe_xcom_push",
]
