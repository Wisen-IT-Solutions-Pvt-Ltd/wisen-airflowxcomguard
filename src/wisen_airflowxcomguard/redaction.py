"""Safe text: masking of credentials, control characters and object paths."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit

REDACTED = "<redacted>"

# Heuristics for well-known credential formats. All are linear-time.
CREDENTIAL_PATTERNS: dict[str, re.Pattern[str]] = {
    "private key": re.compile(r"-----BEGIN [A-Z ]{0,20}PRIVATE KEY-----"),
    "AWS access key": re.compile(r"(?<![A-Z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])"),
    "GitHub token": re.compile(r"(?<![A-Za-z0-9])(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_\w{40})"),
    "Slack token": re.compile(r"(?<![A-Za-z0-9])xox[abprs]-[A-Za-z0-9-]{10}"),
    "Google API key": re.compile(r"(?<![A-Za-z0-9])AIza[A-Za-z0-9_-]{35}"),
    "JSON Web Token": re.compile(
        r"(?<![A-Za-z0-9])eyJ[A-Za-z0-9_-]{8,2048}\.eyJ[A-Za-z0-9_-]{8,8192}\.[A-Za-z0-9_-]{8}"
    ),
    "authorization header": re.compile(r"(?i)^(?:bearer|basic) [A-Za-z0-9._~+/=-]{8}"),
    "URL with password": re.compile(
        r"(?i)(?<![a-z0-9+.-])[a-z][a-z0-9+.-]{0,30}://[^\s/:@?#]{0,200}:[^\s/@?#]{1,200}@"
    ),
    "signed URL": re.compile(
        r"(?i)[?&](?:x-amz-signature|x-goog-signature|sig|signature|access_token|token|api_key"
        r"|password)=[^&\s]{4}"
    ),
}

_CONTROL = re.compile(
    r"[\x00-\x1f\x7f-\x9f\u061c\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff\ud800-\udfff]"
)
_IDENTIFIER = re.compile(r"[A-Za-z_][A-Za-z0-9_-]{0,63}", re.ASCII)
_MAX_KEY = 64

Path = tuple[Any, Any] | None
"""Location in a payload as linked ``(parent, key)`` pairs. ``None`` is the root."""


def find_credential(text: str) -> str | None:
    """Return the name of the credential format that ``text`` seems to contain, if any."""
    for name, pattern in CREDENTIAL_PATTERNS.items():
        if pattern.search(text):
            return name
    return None


def clean_text(text: str, limit: int = 300) -> str:
    """Escape control characters and shorten ``text`` so that it is safe in a terminal or log."""
    if len(text) > limit:
        text = text[: limit - 3] + "..."
    return _CONTROL.sub(lambda match: f"\\u{ord(match.group()):04x}", text)


def class_names(cls: type) -> tuple[str, str]:
    """Return module and qualified name of a class without running code of its metaclass."""
    module = type.__dict__["__module__"].__get__(cls)
    name = type.__dict__["__qualname__"].__get__(cls)
    return (module if type(module) is str else "?", name if type(name) is str else "?")


def type_name(cls: type) -> str:
    """Return a readable type name."""
    module, name = class_names(cls)
    return clean_text(name if module == "builtins" else f"{module}.{name}", 120)


def format_key(key: Any) -> str:
    """Return one path segment. Keys that look like credentials or free text are masked."""
    kind = type(key)
    if kind is str:
        if len(key) > _MAX_KEY or find_credential(key):
            return f"[{REDACTED}]"
        if _IDENTIFIER.fullmatch(key):
            return f".{key}"
        quoted = clean_text(key).replace("'", "\\'")
        return f"['{quoted}']"
    if kind is int and -(10**20) < key < 10**20:
        return f"[{key}]"
    if key is None or kind is bool:
        return f"[{key}]"
    return f"[<{type_name(kind)} key>]"


def format_path(path: Path) -> str:
    """Return a path such as ``$.customers[12].metadata``."""
    parts: list[str] = []
    while path is not None:
        path, key = path
        parts.append(format_key(key))
    if len(parts) > 24:
        parts = [*parts[:12], "...", *parts[-12:]]
    return "$" + "".join(reversed(parts))


def redact_uri(uri: str) -> str:
    """Return ``uri`` with an embedded password and the query string masked, for use in logs."""
    head, question, _ = uri.partition("?")
    try:
        parts = urlsplit(head)
        has_password = parts.password is not None
    except ValueError:
        return REDACTED
    if has_password:
        credentials, _, host = parts.netloc.rpartition("@")
        user = credentials.partition(":")[0]
        head = head.replace(parts.netloc, f"{user}:{REDACTED}@{host}", 1)
    return clean_text(head + (f"?{REDACTED}" if question else ""), 2048)
