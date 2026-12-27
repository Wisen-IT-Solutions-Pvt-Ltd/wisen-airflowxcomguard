"""Parsing and formatting of byte sizes."""

from __future__ import annotations

import re

from .exceptions import XComConfigurationError

_UNITS = {
    "": 1,
    "b": 1,
    "kb": 1000,
    "mb": 1000**2,
    "gb": 1000**3,
    "kib": 1024,
    "mib": 1024**2,
    "gib": 1024**3,
}
_SIZE = re.compile(r"\s*([0-9]{1,18}(?:\.[0-9]{1,9})?)\s*([A-Za-z]{0,3})\s*", re.ASCII)


def parse_size(value: int | str, *, name: str = "size") -> int:
    """Return a size in bytes from an integer or a string such as ``"48KiB"``.

    ``KB``, ``MB`` and ``GB`` are powers of 1000, ``KiB``, ``MiB`` and ``GiB`` powers of 1024.
    """
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        raise XComConfigurationError(f"{name} must be an integer or a string such as '48KiB'")
    if isinstance(value, int):
        if value < 0:
            raise XComConfigurationError(f"{name} must not be negative")
        return value
    match = _SIZE.fullmatch(value)
    unit = _UNITS.get(match.group(2).lower()) if match else None
    if match is None or unit is None:
        raise XComConfigurationError(
            f"{name}: {value[:40]!r} is not a size. Use a number of bytes or a unit "
            "(B, KB, MB, GB, KiB, MiB, GiB)"
        )
    number = match.group(1)
    if "." not in number:
        return int(number) * unit
    if unit == 1:
        raise XComConfigurationError(f"{name}: a number of bytes must be a whole number")
    return int(float(number) * unit)


def format_size(size: int | None) -> str:
    """Return a readable size with binary units, for example ``57.5 KiB``."""
    if size is None:
        return "unknown"
    if size < 1024:
        return f"{size} B"
    amount = float(size)
    for unit in ("KiB", "MiB", "GiB"):
        amount /= 1024
        # 1023.95 would be rounded to "1024.0 KiB"
        if amount < 1023.95 or unit == "GiB":
            break
    return f"{amount:.1f}".removesuffix(".0") + f" {unit}"
