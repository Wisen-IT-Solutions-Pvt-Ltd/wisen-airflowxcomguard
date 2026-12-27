"""Configuration from environment variables and TOML files.

Precedence: explicit arguments, environment variables, configuration file, package defaults.
"""

from __future__ import annotations

import os
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from .exceptions import XComConfigurationError
from .policy import POLICY_FIELDS, XComPolicy, check_names, preset

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib

SERIALIZERS = ("auto", "json", "airflow")
_MAX_CONFIG_BYTES = 1024 * 1024
_ENVIRONMENT = {
    "XCOMGUARD_MODE": ("mode", str),
    "XCOMGUARD_MAX_BYTES": ("max_bytes", str),
    "XCOMGUARD_WARNING_BYTES": ("warning_bytes", str),
    "XCOMGUARD_MAX_DEPTH": ("max_depth", int),
    "XCOMGUARD_MAX_ITEMS": ("max_collection_items", int),
    "XCOMGUARD_DETECT_SECRETS": ("detect_secrets", bool),
    "XCOMGUARD_POLICY": ("policy", str),
    "XCOMGUARD_SERIALIZER": ("serializer", str),
}
_TRUE = {"1", "true", "yes", "on"}
_FALSE = {"0", "false", "no", "off"}


def read_config_file(path: str | os.PathLike[str]) -> dict[str, Any]:
    """Return the settings in a TOML file as policy options, plus ``policy`` and ``serializer``."""
    file = Path(path)
    try:
        with file.open("rb") as stream:
            data = stream.read(_MAX_CONFIG_BYTES + 1)
        if len(data) > _MAX_CONFIG_BYTES:
            raise XComConfigurationError(f"{file}: the file is too large")
        content = tomllib.loads(data.decode("utf-8-sig"))
    except OSError as error:
        raise XComConfigurationError(f"{file}: {error.strerror or 'cannot be read'}") from None
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as error:
        raise XComConfigurationError(f"{file}: not a valid TOML file ({error})") from None

    unknown = set(content) - {"guard", "rules"}
    guard, rules = content.get("guard", {}), content.get("rules", {})
    if not isinstance(guard, dict) or not isinstance(rules, dict):
        raise XComConfigurationError(f"{file}: [guard] and [rules] must be tables")
    unknown |= {f"rules.{name}" for name in set(rules) - {"enabled", "disabled", "severities"}}
    unknown |= {f"guard.{name}" for name in set(guard) - POLICY_FIELDS - {"policy", "serializer"}}
    if unknown:
        raise XComConfigurationError(f"{file}: unknown setting: {', '.join(sorted(unknown))}")
    settings = dict(guard)
    for source, target in (
        ("enabled", "enabled_rules"),
        ("disabled", "disabled_rules"),
        ("severities", "severities"),
    ):
        if source in rules:
            settings[target] = rules[source]
    return settings


def read_environment(environ: Mapping[str, str] | None = None) -> dict[str, Any]:
    """Return the settings in ``XCOMGUARD_*`` environment variables."""
    environ = os.environ if environ is None else environ
    settings: dict[str, Any] = {}
    for variable, (name, kind) in _ENVIRONMENT.items():
        text = environ.get(variable, "").strip()
        if not text:
            continue
        if kind is int:
            if not (text.isascii() and text.isdigit() and len(text) < 19):
                raise XComConfigurationError(f"{variable} must be a whole number")
            settings[name] = int(text)
        elif kind is bool:
            if text.lower() not in _TRUE | _FALSE:
                raise XComConfigurationError(f"{variable} must be true or false")
            settings[name] = text.lower() in _TRUE
        else:
            settings[name] = text
    return settings


def resolve_settings(
    explicit: Mapping[str, Any] | None = None,
    *,
    config: str | os.PathLike[str] | None = None,
    environ: Mapping[str, str] | None = None,
) -> tuple[XComPolicy, str]:
    """Combine all sources and return the policy and the serializer name.

    ``explicit`` may contain any policy option, ``policy`` (a preset name) and ``serializer``.
    Without ``config``, the file named in ``XCOMGUARD_CONFIG`` is read, if any.
    """
    environ = os.environ if environ is None else environ
    path = config or environ.get("XCOMGUARD_CONFIG") or None
    layers = [
        read_config_file(path) if path else {},
        read_environment(environ),
        dict(explicit or {}),
    ]
    base, serializer = "default", "auto"
    settings: dict[str, Any] = {}
    for layer in layers:
        if "policy" in layer:
            # A preset replaces everything from less important sources.
            base, settings = _text(layer.pop("policy"), "policy"), {}
        if "serializer" in layer:
            serializer = _text(layer.pop("serializer"), "serializer")
        check_names(layer)
        if "max_bytes" in layer and "warning_bytes" not in layer:
            # The warning threshold of a less important source belongs to its own maximum.
            settings.pop("warning_bytes", None)
        settings.update(layer)
    if serializer not in SERIALIZERS:
        raise XComConfigurationError(f"serializer must be one of: {', '.join(SERIALIZERS)}")
    return preset(base).with_overrides(**settings), serializer


def _text(value: Any, name: str) -> str:
    if not isinstance(value, str):
        raise XComConfigurationError(f"{name} must be a string")
    return value
