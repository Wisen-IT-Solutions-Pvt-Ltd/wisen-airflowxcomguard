"""Bounded, non-recursive traversal that calculates the serialized size without serializing.

The walker never calls methods of unknown objects, never consumes iterators and never reads files.
It looks at types through ``type(value)`` and uses the methods of the built-in base classes, so an
overridden ``__iter__``, ``__len__``, ``__repr__``, ``__class__`` or property does not run.
"""

from __future__ import annotations

import dataclasses
import enum
import heapq
import io
import json
import sys
import types
from collections.abc import Callable
from json.encoder import encode_basestring, encode_basestring_ascii
from typing import Any

from .models import Observation
from .policy import XComPolicy
from .redaction import Path, class_names, format_path, type_name
from .secrets import SecretDetector

MISSING = object()
OPAQUE = object()
"""Result of a leaf encoder: Airflow supports the type, but its size is not known."""

SERIALIZATION_KINDS = frozenset(
    {
        "live_object",
        "unsupported",
        "generator",
        "file_handle",
        "cycle",
        "invalid_key",
        "invalid_value",
        "opaque",
        "key_type_lost",
        "key_converted",
        "non_finite",
    }
)
"""Kinds that only say something about the built-in serialization strategies."""
FAILURE_KINDS = frozenset(
    {
        "live_object",
        "unsupported",
        "generator",
        "file_handle",
        "cycle",
        "invalid_key",
        "invalid_value",
    }
)

_MAX_OBSERVATIONS = 10
_CHUNK = 1024
_TEXT_CHUNK = 65_536
_FAST_TYPES = {int, float, bool, type(None), str}
_FAST_STRING = 256
_FAST_DICT = 64
_encode_fast = json.JSONEncoder(allow_nan=False).encode
_TOP = 25
_NESTED_MINIMUM = 256
_TABLE_NAMES = frozenset(
    {"DataFrame", "Series", "Table", "LazyFrame", "GeoDataFrame", "RecordBatch"}
)
_TABLE_LIBRARIES = frozenset(
    {"pandas", "polars", "pyarrow", "pyspark", "dask", "geopandas", "modin"}
)
_CONNECTION_NAMES = ("Connection", "Cursor", "Session", "Engine", "Client", "Hook", "Transport")


@dataclasses.dataclass(frozen=True)
class Profile:
    """What the walker needs to know about a serialization format."""

    name: str
    serde: str | None = None
    """``None`` for plain JSON, ``"2"`` or ``"3"`` for the rules of that Airflow version."""
    allow_nan: bool = False
    ascii_only: bool = True
    item_separator: int = 2
    key_separator: int = 2
    encode_leaf: Callable[[str, Any], Any] | None = None
    """Returns ``(size, exact)``, ``OPAQUE`` or ``None`` if the type is not supported."""


@dataclasses.dataclass
class WalkResult:
    """Everything the traversal found out."""

    size: int
    failed: bool
    truncated: bool
    estimated: bool
    opaque: bool
    nodes: int
    depth: int
    largest_collection: int
    binary_bytes: int
    observations: list[Observation]
    totals: dict[str, int]
    contributors: list[tuple[int, int, Path, str, bool]]
    """``(size, -sequence, path, kind, direct)``, largest first."""
    child_sizes: dict[str, int]
    """Serialized size of each direct field, if requested."""

    @property
    def complete(self) -> bool:
        """Whether every value was seen and counted."""
        return not (self.truncated or self.opaque)


class _Frame:
    """An open container."""

    __slots__ = (
        "depth",
        "flat",
        "identity",
        "index",
        "items",
        "kind",
        "length",
        "path",
        "sequence",
        "serde",
        "size",
    )

    def __init__(self, kind: str, path: Path, depth: int, serde: bool, identity: int) -> None:
        self.kind = kind
        self.path = path
        self.depth = depth
        self.serde = serde
        self.identity = identity
        self.sequence: Any = None  # list or tuple
        self.items: Any = None  # iterator of (key, value) pairs of a dictionary
        self.length = 0
        self.index = 0
        self.size = 0
        self.flat = False  # inside a dataclass, where nested dataclasses become plain dictionaries


class Walker:
    """Traverse one payload. Use an instance only once."""

    def __init__(
        self,
        policy: XComPolicy,
        profile: Profile,
        secrets: SecretDetector,
        *,
        collect_children: bool = False,
    ) -> None:
        self.policy = policy
        self.profile = profile
        self.secrets = secrets
        self.collect_children = collect_children
        self.child_sizes: dict[str, int] = {}
        self.total = 0
        self.nodes = 0
        self.depth = 0
        self.largest = 0
        self.binary_bytes = 0
        self.failed = False
        self.truncated = False
        self.stopped = False
        self.estimated = False
        self.opaque = False
        self.observations: list[Observation] = []
        self.totals: dict[str, int] = {}
        self._stack: list[_Frame] = []
        self._active: set[int] = set()
        self._direct: list[tuple[int, int, Path, str, bool]] = []
        self._nested: dict[str, list[tuple[int, int, Path, str, bool]]] = {}
        self._sequence = 0
        self._max_nodes = policy.max_nodes
        self._max_total = int(policy.max_inspection_bytes)
        self._max_string = int(policy.max_string_bytes)

    # -- main loop ---------------------------------------------------------------------------

    def walk(self, value: Any) -> WalkResult:
        """Traverse ``value``."""
        serde = self.profile.serde
        in_serde = serde == "3" or (serde == "2" and issubclass(type(value), tuple))
        self._add(self._visit(value, None, 0, in_serde, False), None, None)
        stack = self._stack
        while stack:
            frame = stack[-1]
            if self.stopped or not self._advance(frame):
                stack.pop()
                self._active.discard(frame.identity)
                self._close(frame)
        contributors = [item for heap in (self._direct, *self._nested.values()) for item in heap]
        contributors.sort(key=lambda item: item[:2], reverse=True)
        return WalkResult(
            size=self.total,
            failed=self.failed,
            truncated=self.truncated,
            estimated=self.estimated,
            opaque=self.opaque,
            nodes=self.nodes,
            depth=self.depth,
            largest_collection=self.largest,
            binary_bytes=self.binary_bytes,
            observations=self.observations,
            totals=self.totals,
            contributors=contributors,
            child_sizes=self.child_sizes,
        )

    def _advance(self, frame: _Frame) -> bool:
        """Handle the next element of a container. Return ``False`` at its end."""
        if frame.sequence is not None:
            index = frame.index
            if index >= frame.length:
                return False
            if index % _CHUNK == 0 and frame.length - index > 16 and self._fast_chunk(frame):
                return True
            frame.index = index + 1
            reader = list if issubclass(type(frame.sequence), list) else tuple
            try:
                value = reader.__getitem__(frame.sequence, index)
            except IndexError:  # another thread changed the list
                self._stop()
                return False
            key: Any = index
        else:
            try:
                key, value = next(frame.items)
            except StopIteration:
                return False
            except RuntimeError:  # another thread changed the dictionary
                self._stop()
                return False
            key_size = self._key(key, value, frame)
            self.total += key_size
            frame.size += key_size
        path = (frame.path, key)
        size = self._visit(value, path, frame.depth, frame.serde, frame.flat)
        self._add(size, frame, path, value)
        return True

    def _add(self, size: int | None, frame: _Frame | None, path: Path, value: Any = None) -> None:
        """Count a finished value. ``None`` means that a container was opened instead."""
        if size is None:
            return
        self.total += size
        if frame is not None:
            frame.size += size
            direct = frame.depth == 1
            if direct or size >= _NESTED_MINIMUM:
                cls = type(value)
                kind = "object" if cls is dict else "string" if issubclass(cls, str) else "other"
                self._contribute(size, path, kind, direct)
        if self.total > self._max_total:
            self._stop()

    def _close(self, frame: _Frame) -> None:
        if self._stack:
            parent = self._stack[-1]
            parent.size += frame.size
            self._contribute(frame.size, frame.path, frame.kind, parent.depth == 1)

    def _contribute(self, size: int, path: Path, kind: str, direct: bool) -> None:
        if direct and self.collect_children and path is not None and type(path[1]) is str:
            self.child_sizes[path[1]] = size
        if not direct and size < _NESTED_MINIMUM:
            return
        self._sequence += 1
        entry = (size, -self._sequence, path, kind, direct)
        heap = self._direct if direct else self._nested.setdefault(kind, [])
        if len(heap) < _TOP:
            heapq.heappush(heap, entry)
        elif size > heap[0][0]:
            heapq.heapreplace(heap, entry)

    def _stop(self) -> None:
        if not self.stopped:
            self.truncated = self.stopped = True
            self.observe("truncated", None, "", nodes=self.nodes, size=self.total)

    def observe(self, kind: str, path: Path, value_type: str, **details: Any) -> None:
        """Record a fact. Only the first ones of each kind are kept, but all are counted."""
        count = self.totals.get(kind, 0)
        self.totals[kind] = count + 1
        if kind in FAILURE_KINDS:
            self.failed = True
        if count < _MAX_OBSERVATIONS:
            self.observations.append(Observation(kind, format_path(path), value_type, details))

    # -- values ------------------------------------------------------------------------------

    def _visit(self, value: Any, path: Path, depth: int, serde: bool, flat: bool) -> int | None:
        """Return the size of a value, or ``None`` after opening a container."""
        self.nodes += 1
        if self.nodes > self._max_nodes:
            self._stop()
            return 0
        if value is None or value is True:
            return 4
        if value is False:
            return 5
        cls = type(value)
        if issubclass(cls, str):
            return self._string(value, path)
        if serde and cls is not int and cls is not float and class_names(cls)[0] == "numpy":
            return self._other(value, cls, path, depth, serde, flat)
        if issubclass(cls, int):
            return self._integer(value, path)
        if issubclass(cls, float):
            text = float.__repr__(value)
            if text in ("nan", "inf", "-inf"):
                self.observe("non_finite", path, type_name(cls))
                if not self.profile.allow_nan:
                    self.failed = True
                return {"nan": 3, "inf": 8, "-inf": 9}[text]
            return len(text)
        if issubclass(cls, dict):
            return self._open_dict(value, cls, path, depth, serde, flat)
        if issubclass(cls, (list, tuple)):
            return self._open_sequence(value, cls, path, depth, serde, flat)
        return self._other(value, cls, path, depth, serde, flat)

    def _string(self, value: str, path: Path) -> int:
        length = str.__len__(value)
        size = self._string_size(value, length, path)
        if size > self._max_string:
            start = str.__getitem__(value, slice(0, 256))
            self.observe(
                "large_string", path, "str", size=size, characters=length, base64=_is_base64(start)
            )
        if self.secrets.check_values and length >= 8:
            found = self.secrets.match_value(str.__getitem__(value, slice(0, 8192)))
            if found and not self.secrets.is_allowed_path(format_path(path)):
                self.observe("secret", path, "str", reason=found)
        return size

    def _string_size(self, value: str, length: int, path: Path) -> int:
        encode = encode_basestring_ascii if self.profile.ascii_only else encode_basestring
        size = 2
        for start in range(0, length, _TEXT_CHUNK):
            part = value if length <= _TEXT_CHUNK else value[start : start + _TEXT_CHUNK]
            if type(part) is not str:
                part = str.__getitem__(value, slice(start, start + _TEXT_CHUNK))
            text = encode(part)
            if self.profile.ascii_only:
                size += len(text) - 2
            else:
                try:
                    size += len(text.encode("utf-8")) - 2
                except UnicodeEncodeError:
                    self.observe("invalid_value", path, "str", reason="surrogate")
                    return size
            if size > self._max_total:
                self._stop()
                break
        return size

    def _integer(self, value: int, path: Path) -> int:
        bits = int.bit_length(value)
        if bits < 10_000:
            return len(int.__repr__(value))
        # Python refuses to convert very large integers to text, and Airflow uses that conversion.
        digits = int(bits * 0.30103) + 1
        read_limit: Callable[[], int] | None = getattr(sys, "get_int_max_str_digits", None)
        limit = read_limit() if read_limit else 0
        if limit and digits > limit:
            self.observe("invalid_value", path, "int", reason="integer", digits=digits)
        else:
            self.estimated = True
        return digits

    def _key(self, key: Any, value: Any, frame: _Frame) -> int:
        """Return the size of a dictionary key."""
        cls = type(key)
        if issubclass(cls, str):
            if (
                self.secrets.check_names
                and self.secrets.is_sensitive_name(str.__getitem__(key, slice(None)))
                and _has_content(value)
            ):
                path = (frame.path, key)
                if not self.secrets.is_allowed_path(format_path(path)):
                    self.observe("secret", path, type_name(type(value)), reason="field name")
            length = str.__len__(key)
            return self._string_size(key, length, (frame.path, key))
        if key is None or issubclass(cls, (int, float)):
            self.observe("key_type_lost", frame.path, type_name(cls))
            if key is None:
                return 6
            if cls is bool:
                return 6 if key else 7
            if issubclass(cls, float):
                return len(float.__repr__(key)) + 2
            return self._integer(key, frame.path) + 2
        kind = "key_converted" if frame.serde else "invalid_key"
        self.observe(kind, frame.path, type_name(cls))
        self.estimated = True
        return 16

    # -- containers --------------------------------------------------------------------------

    def _open(
        self, value: Any, kind: str, path: Path, depth: int, serde: bool, flat: bool, wrapper: int
    ) -> _Frame | None:
        """Start a container, unless it contains itself or is too deep."""
        identity = id(value)
        if identity in self._active:
            self.observe("cycle", path, type_name(type(value)))
            return None
        depth += 1
        self.depth = max(self.depth, depth)
        if depth > self.policy.max_depth:
            self.observe("depth", path, type_name(type(value)), limit=self.policy.max_depth)
            self.truncated = True
            return None
        frame = _Frame(kind, path, depth, serde, identity)
        frame.size = wrapper
        frame.flat = flat
        self.total += wrapper
        self._active.add(identity)
        self._stack.append(frame)
        return frame

    def _count(self, value_type: str, path: Path, length: int, is_dict: bool) -> int:
        """Check the number of items and return the size of brackets and separators."""
        self.largest = max(self.largest, length)
        limit = self.policy.dict_limit if is_dict else self.policy.max_collection_items
        if length > limit:
            self.observe("large_collection", path, value_type, items=length, limit=limit)
        separators = max(length - 1, 0) * self.profile.item_separator
        return 2 + separators + (length * self.profile.key_separator if is_dict else 0)

    def _open_dict(
        self, value: Any, cls: type, path: Path, depth: int, serde: bool, flat: bool
    ) -> int | None:
        if cls is dict and depth > 0:
            fast = self._fast_dict(value, depth)
            if fast is not None:
                return fast
        if (
            self.profile.serde
            and (serde or depth == 0)
            and (dict.__contains__(value, "__classname__") or dict.__contains__(value, "__id__"))
        ):
            self.observe("invalid_value", path, type_name(cls), reason="reserved")
        frame = self._open(value, "object", path, depth, serde, flat, 0)
        if frame is None:
            return 2
        size = self._count(type_name(cls), path, dict.__len__(value), True)
        frame.size += size
        self.total += size
        frame.items = iter(dict.items(value))
        return None

    def _open_sequence(
        self, value: Any, cls: type, path: Path, depth: int, serde: bool, flat: bool
    ) -> int | None:
        wrapper = 0
        base: Any = list
        if issubclass(cls, tuple):
            base = tuple
            if serde:
                if cls is not tuple and static_attribute(cls, "_fields") is MISSING:
                    return self._other(value, cls, path, depth, serde, flat)
                wrapper = wrapper_size("builtins.tuple", 1)
        frame = self._open(value, "array", path, depth, serde, flat, wrapper)
        if frame is None:
            return 2
        self._fill_sequence(frame, value, type_name(cls), base.__len__(value))
        return None

    def _fill_sequence(self, frame: _Frame, value: Any, value_type: str, length: int) -> None:
        size = self._count(value_type, frame.path, length, False)
        frame.size += size
        self.total += size
        frame.sequence = value
        frame.length = length

    def _fast_chunk(self, frame: _Frame) -> bool:
        """Measure up to 1024 simple values at once with the C encoder."""
        if (
            not self.profile.ascii_only
            or self.profile.item_separator != 2
            or type(frame.sequence) not in (list, tuple)
        ):
            return False
        chunk = frame.sequence[frame.index : frame.index + _CHUNK]
        kinds = set(map(type, chunk))
        if not kinds <= _FAST_TYPES or self.nodes + len(chunk) > self._max_nodes:
            return False
        if str in kinds and (
            self.secrets.check_values
            or max(len(item) for item in chunk if type(item) is str) > _FAST_STRING
        ):
            return False
        try:
            text = _encode_fast(chunk)
        except ValueError:  # NaN, infinity or a very large integer
            return False
        size = len(text) - 2 - 2 * (len(chunk) - 1)
        self.nodes += len(chunk)
        frame.index += len(chunk)
        frame.size += size
        self.total += size
        if self.total > self._max_total:
            self._stop()
        return True

    def _fast_dict(self, value: dict[Any, Any], depth: int) -> int | None:
        """Measure a small dictionary of simple values, such as a table row, in one step.

        Returns ``None`` if anything in it needs a closer look.
        """
        count = len(value)
        if (
            count > _FAST_DICT
            or count > self.policy.dict_limit
            or depth >= self.policy.max_depth
            or self.nodes + count > self._max_nodes
            or not self.profile.ascii_only
            or self.profile.item_separator != 2
            or self.secrets.check_values
        ):
            return None
        is_sensitive = self.secrets.is_sensitive_name
        check_names = self.secrets.check_names
        for key, item in value.items():
            if type(key) is not str or type(item) not in _FAST_TYPES:
                return None
            if type(item) is str and len(item) > _FAST_STRING:
                return None
            if check_names and is_sensitive(key):
                return None
        if self.profile.serde and ("__classname__" in value or "__id__" in value):
            return None
        try:
            size = len(_encode_fast(value))
        except ValueError:  # NaN, infinity or a very large integer
            return None
        self.nodes += count
        self.depth = max(self.depth, depth + 1)
        self.largest = max(self.largest, count)
        return size

    # -- everything that is not plain JSON ---------------------------------------------------

    def _other(
        self, value: Any, cls: type, path: Path, depth: int, serde: bool, flat: bool
    ) -> int | None:
        name = type_name(cls)
        if self._binary(value, cls, name, path):
            return 0
        module, short_name = class_names(cls)
        library = module.partition(".")[0]
        if library in _TABLE_LIBRARIES and short_name in _TABLE_NAMES:
            is_pandas = library == "pandas" and short_name == "DataFrame"
            self.observe("dataframe", path, name, **(_table_shape(value) if is_pandas else {}))
        elif library == "numpy" and short_name == "ndarray":
            self.observe(
                "numpy_array",
                path,
                name,
                shape=list(value.shape),
                dtype=str(value.dtype),
                items=int(value.size),
                buffer_bytes=int(value.nbytes),
            )
        if self.profile.serde:
            result = self._airflow_type(value, cls, path, depth, flat)
            if result is not MISSING:
                return result  # type: ignore[no-any-return]
        kind, reason = classify(cls)
        self.observe(kind, path, name, reason=reason)
        return 0

    def _binary(self, value: Any, cls: type, name: str, path: Path) -> bool:
        if issubclass(cls, bytes):
            size = bytes.__len__(value)
        elif issubclass(cls, bytearray):
            size = bytearray.__len__(value)
        elif cls is memoryview:
            size = value.nbytes
        elif cls is io.BytesIO:
            size = 0 if value.closed else len(value.getbuffer())
        else:
            return False
        self.binary_bytes += size
        if size > int(self.policy.max_binary_bytes):
            self.observe("large_binary", path, name, size=size)
        self.observe("unsupported", path, name, reason="binary")
        self._contribute(size, path, "binary", False)
        return True

    def _airflow_type(self, value: Any, cls: type, path: Path, depth: int, flat: bool) -> Any:
        """Handle the types that Airflow serializes in addition to JSON."""
        if cls in (set, frozenset):
            wrapper = wrapper_size(f"builtins.{cls.__name__}", 1)
            frame = self._open(value, "array", path, depth, True, flat, wrapper)
            if frame is None:
                return 2
            if len(value) > self._max_nodes:
                self._count(cls.__name__, path, len(value), False)
                self._stop()
            else:
                self._fill_sequence(frame, tuple(value), cls.__name__, len(value))
            return None
        qualified = ".".join(class_names(cls))
        encoded = self.profile.encode_leaf(qualified, value) if self.profile.encode_leaf else None
        if encoded is OPAQUE:
            self.opaque = True
            self.observe("opaque", path, type_name(cls))
            return 0
        if encoded is not None:
            size, exact = encoded
            self.estimated = self.estimated or not exact
            return size
        has_hook = static_attribute(cls, "serialize") is not MISSING
        data = None if has_hook else _field_values(value, cls)
        if data is None:
            return MISSING
        is_dataclass = static_attribute(cls, "__dataclass_fields__") is not MISSING
        version = static_attribute(cls, "__version__")
        wrapper = 0 if flat else wrapper_size(qualified, version if type(version) is int else 1)
        frame = self._open(value, "object", path, depth, True, is_dataclass, wrapper)
        if frame is None:
            return 2
        size = self._count(type_name(cls), path, len(data), True)
        frame.size += size
        self.total += size
        frame.items = iter(data.items())
        return None


def static_attribute(cls: type, name: str) -> Any:
    """Look up a class attribute without triggering descriptors or ``__getattr__``."""
    for base in type.__dict__["__mro__"].__get__(cls):
        namespace = type.__dict__["__dict__"].__get__(base)
        if name in namespace:
            return namespace[name]
    return MISSING


def wrapper_size(name: str, version: int) -> int:
    """Return the size of the envelope that Airflow puts around a value that is not plain JSON."""
    return len(json.dumps({"__classname__": name, "__version__": version, "__data__": 0})) - 1


def _field_values(value: Any, cls: type) -> dict[str, Any] | None:
    """Return the fields of a dataclass or attrs object without running properties."""
    declared = static_attribute(cls, "__dataclass_fields__")
    if declared is not MISSING:
        if type(declared) is not dict:
            return None
        names = [
            name
            for name, item in declared.items()
            if type(item) is dataclasses.Field
            and getattr(item, "_field_type", None) is getattr(dataclasses, "_FIELD", None)
        ]
    else:
        declared = static_attribute(cls, "__attrs_attrs__")
        if not issubclass(type(declared), tuple):
            return None
        if any(class_names(type(item))[0].partition(".")[0] != "attr" for item in declared):
            return None
        names = [item.name for item in declared if item.init]
    try:
        stored = object.__getattribute__(value, "__dict__")
    except AttributeError:
        stored = {}
    result = {}
    for name in names:
        if name in stored:
            result[name] = stored[name]
            continue
        slot = static_attribute(cls, name)
        if type(slot) is types.MemberDescriptorType:
            try:
                result[name] = slot.__get__(value, cls)
            except AttributeError:
                return None
        else:
            return None
    return result


def _table_shape(value: Any) -> dict[str, Any]:
    """Return the dimensions of a pandas DataFrame. Other libraries may have to compute them."""
    try:
        return {
            "rows": len(value.index),
            "columns": len(value.columns),
            "memory_bytes": int(value.memory_usage(index=True, deep=False).sum()),
        }
    except Exception:  # a broken or unusual frame must not end the inspection
        return {}


_EXECUTABLE = (
    types.FunctionType,
    types.BuiltinFunctionType,
    types.MethodType,
    type,
    types.ModuleType,
    types.CodeType,
)
_GENERATORS = (types.GeneratorType, types.CoroutineType, types.AsyncGeneratorType)


def classify(cls: type) -> tuple[str, str]:
    """Return the observation kind and a reason for a type that cannot be serialized."""
    if issubclass(cls, _GENERATORS):
        return "generator", "generator"
    module, name = class_names(cls)
    if issubclass(cls, io.IOBase) or module == "tempfile":
        return "file_handle", "file"
    if issubclass(cls, _EXECUTABLE) or module == "functools":
        return "live_object", "executable"
    if module in ("socket", "ssl"):
        return "live_object", "connection"
    if module in ("_thread", "threading") or module.startswith("multiprocessing"):
        return "live_object", "lock"
    if name.endswith(_CONNECTION_NAMES):
        return "live_object", "connection"
    if static_attribute(cls, "__next__") is not MISSING:
        return "generator", "iterator"
    if issubclass(cls, enum.Enum):
        return "unsupported", "enum"
    if module.partition(".")[0] == "numpy":
        return "unsupported", "array"
    if module == "builtins" or static_attribute(cls, "__iter__") is not MISSING:
        return "unsupported", "collection"
    return "unsupported", "type"


def _has_content(value: Any) -> bool:
    """Return whether a field with a suspicious name holds something that could be a credential."""
    if value is None or type(value) is bool:
        return False
    if type(value) in (str, bytes, list, tuple, dict):
        return bool(value) and not (type(value) is str and not value.strip("*"))
    return True


_BASE64 = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=_-\r\n")


def _is_base64(start: str) -> bool:
    """Guess from the beginning of a text whether it is Base64. Nothing is decoded."""
    if start.startswith("data:"):
        return ";base64," in start
    return (
        len(start) >= 64
        and _BASE64.issuperset(start)
        and any(char.isdigit() for char in start)
        and any(char.isupper() for char in start)
        and any(char.islower() for char in start)
    )
