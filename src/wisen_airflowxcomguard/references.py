"""Typed reference to data that is stored outside XCom."""

from __future__ import annotations

import math
from collections.abc import Mapping
from dataclasses import dataclass, field, fields
from typing import Any
from urllib.parse import urlsplit

from .exceptions import XComConfigurationError, XComSensitiveDataError
from .redaction import find_credential, redact_uri

_STORAGE = {
    "s3": "Amazon S3",
    "s3a": "Amazon S3",
    "gs": "Google Cloud Storage",
    "gcs": "Google Cloud Storage",
    "abfs": "Azure Blob Storage",
    "abfss": "Azure Blob Storage",
    "wasb": "Azure Blob Storage",
    "wasbs": "Azure Blob Storage",
    "az": "Azure Blob Storage",
    "file": "file system",
    "": "file system",
    "http": "HTTP",
    "https": "HTTP",
}


@dataclass(frozen=True)
class XComReference:
    """Location and description of stored data, small enough for XCom.

    Nothing is uploaded, downloaded or checked for existence. A URI with a password or a signature
    is rejected, because the reference would store it in the metadata database. A connection ID as
    in ``s3://my_conn@bucket/key`` is accepted.
    """

    uri: str
    format: str | None = None
    size_bytes: int | None = None
    content_type: str | None = None
    row_count: int | None = None
    checksum: str | None = None
    """For example ``sha256:...``."""
    metadata: Mapping[str, str | int | float | bool | None] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not isinstance(self.uri, str) or not self.uri.strip():
            raise XComConfigurationError("uri must be a non-empty string")
        if any(ord(char) < 32 or ord(char) == 127 for char in self.uri):
            raise XComConfigurationError("uri must not contain control characters")
        if len(self.uri) > 4096:
            raise XComConfigurationError("uri must not be longer than 4096 characters")
        try:
            password = urlsplit(self.uri).password
        except ValueError:
            raise XComConfigurationError("uri is not valid") from None
        if password is not None or find_credential(self.uri):
            raise XComSensitiveDataError(
                f"The URI {redact_uri(self.uri)} contains a credential. Use a URI without it and "
                "an Airflow Connection."
            )
        for name in ("format", "content_type", "checksum"):
            value = getattr(self, name)
            if value is not None and not isinstance(value, str):
                raise XComConfigurationError(f"{name} must be a string")
        for name in ("size_bytes", "row_count"):
            value = getattr(self, name)
            if value is not None and (
                isinstance(value, bool) or not isinstance(value, int) or value < 0
            ):
                raise XComConfigurationError(f"{name} must be a whole number of at least 0")
        if not isinstance(self.metadata, Mapping):
            raise XComConfigurationError("metadata must be a dictionary")
        for key, value in self.metadata.items():
            is_simple = value is None or isinstance(value, (str, int, float, bool))
            if not isinstance(key, str) or not is_simple:
                raise XComConfigurationError("metadata must map strings to simple values")
            if isinstance(value, float) and not math.isfinite(value):
                raise XComConfigurationError("metadata must not contain NaN or infinity")
        object.__setattr__(self, "metadata", dict(self.metadata))

    @property
    def storage(self) -> str:
        """Kind of storage according to the scheme, for example ``Amazon S3``."""
        scheme, separator, _ = self.uri.partition("://")
        return _STORAGE.get(scheme.lower() if separator else "", "application-defined")

    def to_dict(self) -> dict[str, Any]:
        """Return a dictionary for XCom, without fields that are not set."""
        result = {item.name: getattr(self, item.name) for item in fields(self)}
        result["metadata"] = dict(self.metadata) or None
        return {name: value for name, value in result.items() if value is not None}

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> XComReference:
        """Create a reference from the result of ``to_dict``."""
        unknown = sorted(str(name) for name in set(data) - {item.name for item in fields(cls)})
        if unknown or "uri" not in data:
            problem = f"unknown field: {', '.join(unknown)}" if unknown else "uri is missing"
            raise XComConfigurationError(f"not an XCom reference, {problem}")
        return cls(**data)
