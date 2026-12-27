"""Enumerations used in policies and reports."""

from __future__ import annotations

from enum import Enum


class Severity(str, Enum):
    """How serious a finding is."""

    INFO = "INFO"
    WARNING = "WARNING"
    ERROR = "ERROR"

    @property
    def rank(self) -> int:
        """Numeric order: INFO < WARNING < ERROR."""
        return _RANKS[self.value]


_RANKS = {"INFO": 0, "WARNING": 1, "ERROR": 2}


class GuardMode(str, Enum):
    """What the guard does with a violation."""

    OBSERVE = "observe"
    WARN = "warn"
    STRICT = "strict"


class MeasurementType(str, Enum):
    """How a size was obtained."""

    MEASURED = "measured"
    """The exact number of bytes the serialization strategy produces."""
    ESTIMATED = "estimated"
    """An approximation: at least one part was not serialized for real."""
    BOUNDED = "bounded"
    """A lower bound: some of the payload was not, or could not be, counted."""
    UNAVAILABLE = "unavailable"
    """No size is known."""


class ValidationStatus(str, Enum):
    """Overall result of an inspection."""

    VALID = "valid"
    WARNING = "warning"
    INVALID = "invalid"
    INCOMPLETE = "incomplete"
    """Nothing blocking was found, but part of the payload could not be inspected."""
