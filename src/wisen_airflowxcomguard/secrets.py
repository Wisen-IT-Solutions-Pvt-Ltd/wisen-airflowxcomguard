"""Heuristic detection of credentials by field name and, optionally, by format."""

from __future__ import annotations

import re
from fnmatch import fnmatchcase

from .policy import XComPolicy
from .redaction import find_credential

_SCAN_LIMIT = 8192
_CACHE_LIMIT = 10_000
_BOUNDARY = re.compile(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")
_SEPARATORS = re.compile(r"[^A-Za-z0-9]+")
# Applied to the snake_case form of a name, so "accessToken" and "ACCESS-TOKEN" match as well.
_SENSITIVE_NAME = re.compile(
    r"(?:^|_)(?:password|passwd|passphrase|pwd|secret|secrets|credential|credentials"
    r"|(?:api|private|access|secret|encryption|signing|ssh|fernet)_?key"
    r"|(?:access|refresh|auth|bearer|session|id|api|secret|oauth)_?token|token"
    r"|authorization|(?:connection|conn)_?(?:string|str)|client_?secret)$"
)


class SecretDetector:
    """Decide whether a field is suspicious. Values are never stored or returned."""

    def __init__(self, policy: XComPolicy) -> None:
        self.check_names = policy.detect_secrets
        self.check_values = policy.detect_secret_values or bool(policy.secret_value_patterns)
        self._formats = policy.detect_secret_values
        self._names = [re.compile(text, re.IGNORECASE) for text in policy.secret_key_patterns]
        self._values = [re.compile(text) for text in policy.secret_value_patterns]
        self._allowed_names = {x.lower() for x in policy.secret_allowlist if not x.startswith("$")}
        self._allowed_paths = [x for x in policy.secret_allowlist if x.startswith("$")]
        self._cache: dict[str, bool] = {}

    def is_sensitive_name(self, name: str) -> bool:
        """Return whether a field name suggests a credential."""
        known = self._cache.get(name)
        if known is None:
            known = self._match_name(name[:200])
            if len(self._cache) < _CACHE_LIMIT:
                self._cache[name] = known
        return known

    def _match_name(self, name: str) -> bool:
        if name.lower() in self._allowed_names:
            return False
        snake = _SEPARATORS.sub("_", _BOUNDARY.sub("_", name)).strip("_").lower()
        return bool(_SENSITIVE_NAME.search(snake)) or any(p.search(name) for p in self._names)

    def match_value(self, text: str) -> str | None:
        """Return which credential format the beginning of ``text`` matches, if any."""
        text = text[:_SCAN_LIMIT]
        found = find_credential(text) if self._formats else None
        if found is None and any(pattern.search(text) for pattern in self._values):
            found = "custom pattern"
        return found

    def is_allowed_path(self, path: str) -> bool:
        """Return whether the allowlist contains this path. ``*`` matches any text."""
        return any(
            # fnmatch gives brackets a meaning, but in a path they are an index.
            fnmatchcase(path, pattern.replace("[", "[[]"))
            for pattern in self._allowed_paths
        )
