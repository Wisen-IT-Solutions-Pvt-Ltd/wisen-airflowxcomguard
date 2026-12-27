"""Exceptions. Messages never contain payload values."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .models import Finding, InspectionReport


class XComGuardError(Exception):
    """Base class of all exceptions of this package."""


class XComConfigurationError(XComGuardError, ValueError):
    """A policy, option or configuration file is invalid."""


class XComAuditError(XComGuardError):
    """An audit could not be carried out."""


class XComAuditConnectionError(XComAuditError):
    """The Airflow API could not be reached or refused the credentials."""


class XComPolicyViolation(XComGuardError):
    """A payload violates the policy.

    ``report`` holds the complete inspection and ``findings`` the ones that caused the exception.
    """

    def __init__(self, message: str, report: InspectionReport | None = None) -> None:
        super().__init__(message)
        self.report = report

    @property
    def findings(self) -> tuple[Finding, ...]:
        """The blocking findings."""
        return self.report.blocking_findings if self.report else ()

    def __reduce__(self) -> tuple[object, ...]:
        # Airflow may pickle an exception to pass it between processes.
        return (type(self), (str(self), self.report))


class XComPayloadTooLargeError(XComPolicyViolation):
    """The payload, or a part of it, is larger than the policy allows."""


class XComSerializationError(XComPolicyViolation):
    """The payload cannot be serialized."""


class XComUnsupportedTypeError(XComSerializationError):
    """The payload contains a type the serializer does not support."""


class XComSensitiveDataError(XComPolicyViolation):
    """The payload seems to contain a credential."""


class XComInspectionLimitError(XComPolicyViolation):
    """The payload could not be inspected completely."""
