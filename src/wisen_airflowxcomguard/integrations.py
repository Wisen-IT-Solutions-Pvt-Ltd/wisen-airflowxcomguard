"""Integration with Airflow tasks. Airflow is only imported by functions that need it."""

from __future__ import annotations

import functools
import inspect
import logging
import typing
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, Protocol, TypeVar, overload

from .enums import GuardMode
from .exceptions import XComConfigurationError, XComGuardError
from .guard import XComGuard
from .models import InspectionReport
from .policy import XComPolicy
from .redaction import class_names, format_key, type_name

logger = logging.getLogger("wisen_airflowxcomguard")

Function = TypeVar("Function", bound=Callable[..., Any])
OnReport = Callable[[InspectionReport], object]


class TaskInstanceLike(Protocol):
    """The part of an Airflow task instance that ``safe_xcom_push`` uses."""

    def xcom_push(self, key: str, value: Any) -> Any:
        """Push a value."""
        ...


def _build_guard(guard: XComGuard | None, options: dict[str, Any]) -> XComGuard:
    if guard is None:
        return XComGuard(**options)
    if options:
        raise XComConfigurationError(
            f"use either guard or other options, not both: {', '.join(sorted(options))}"
        )
    return guard


def _check(
    guard: XComGuard,
    value: object,
    label: str,
    multiple_outputs: bool = False,
    on_report: OnReport | None = None,
) -> None:
    """Inspect and enforce. Only strict mode may ever stop a task."""
    try:
        report = guard.inspect(value, multiple_outputs=multiple_outputs)
    except Exception as error:
        if guard.mode is GuardMode.STRICT:
            raise
        logger.warning("XCom guard for %s: inspection failed (%s)", label, type_name(type(error)))
        return
    if on_report is not None:
        try:
            on_report(report)
        except Exception as error:
            logger.warning("XCom guard for %s: on_report failed (%s)", label, type(error).__name__)
    guard.enforce(report, label=label)


@overload
def guard_xcom(function: Function) -> Function: ...


@overload
def guard_xcom(
    function: None = None,
    *,
    guard: XComGuard | None = None,
    multiple_outputs: bool | None = None,
    on_report: OnReport | None = None,
    **options: Any,
) -> Callable[[Function], Function]: ...


def guard_xcom(
    function: Any = None,
    *,
    guard: XComGuard | None = None,
    multiple_outputs: bool | None = None,
    on_report: OnReport | None = None,
    **options: Any,
) -> Any:
    """Validate the return value of a TaskFlow function before Airflow stores it.

    Put it **below** ``@task``::

        @task
        @guard_xcom(max_bytes="48KiB", mode="strict")
        def extract() -> dict: ...

    ``options`` are those of ``XComGuard``: ``policy``, ``serializer``, ``rules`` or single policy
    options. ``multiple_outputs`` should match ``@task(multiple_outputs=...)``; by default it is
    derived from the return annotation in the same way as in Airflow. ``on_report`` is called with
    every report, for example to send the size to a metrics system.

    The value itself is returned unchanged. Values that the function pushes with ``xcom_push`` are
    not seen by the decorator, see ``safe_xcom_push`` and ``guard_xcom_backend``.
    """
    active = _build_guard(guard, options)

    def decorate(target: Any) -> Any:
        if not inspect.isroutine(target) and not isinstance(target, functools.partial):
            raise XComConfigurationError(
                "guard_xcom must be applied to the function: write @guard_xcom below @task"
            )
        outputs = _returns_mapping(target) if multiple_outputs is None else multiple_outputs
        label = f"task function {getattr(target, '__name__', 'partial')}"

        if inspect.iscoroutinefunction(target):

            @functools.wraps(target)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                result = await target(*args, **kwargs)
                _check(active, result, label, outputs, on_report)
                return result

            return async_wrapper

        @functools.wraps(target)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            result = target(*args, **kwargs)
            _check(active, result, label, outputs, on_report)
            return result

        return wrapper

    return decorate if function is None else decorate(function)


def _returns_mapping(function: Any) -> bool:
    """Return whether Airflow would infer ``multiple_outputs`` from the return annotation."""
    annotation = getattr(function, "__annotations__", {}).get("return")
    if annotation is None:
        return False

    def probe() -> None: ...

    probe.__annotations__ = {"return": annotation}
    try:
        hints = typing.get_type_hints(probe, getattr(function, "__globals__", {}))
    except Exception:  # an annotation that exists only for type checkers
        return False
    kind = typing.get_origin(hints["return"]) or hints["return"]
    return isinstance(kind, type) and issubclass(kind, Mapping)


def safe_xcom_push(
    task_instance: TaskInstanceLike,
    key: str,
    value: Any,
    *,
    guard: XComGuard | None = None,
    on_report: OnReport | None = None,
    **options: Any,
) -> Any:
    """Validate ``value`` and push it with ``task_instance.xcom_push``.

    In strict mode nothing is pushed if the policy is violated. Key, value and return value are
    passed on unchanged, and exceptions of Airflow are not caught. ``options`` are those of
    ``XComGuard``.
    """
    active = _build_guard(guard, options)
    label = f"XCom key {format_key(key).lstrip('.')}"
    _check(active, value, label, on_report=on_report)
    return task_instance.xcom_push(key=key, value=value)


@dataclass(frozen=True)
class BackendInfo:
    """The XCom backend that the Airflow configuration selects."""

    class_name: str
    offloads: bool | None
    """Whether large values go to object storage. ``None`` for a backend that is not known."""
    threshold_bytes: int | None = None
    pickling: bool = False
    """Whether Airflow 2 stores pickled values, for which the measured sizes do not apply."""

    def apply_to(self, policy: XComPolicy) -> XComPolicy:
        """Return ``policy`` with the offloading threshold of this backend."""
        if not self.offloads or self.threshold_bytes is None:
            return policy
        return policy.with_overrides(offload_threshold_bytes=self.threshold_bytes)


_OBJECT_STORAGE = "airflow.providers.common.io.xcom.backend.XComObjectStorageBackend"


def detect_backend(backend: type | None = None) -> BackendInfo:
    """Read the XCom backend and its threshold from the configuration of the installed Airflow.

    Pass a class to describe that backend instead of the configured one. Nothing is changed and no
    storage is accessed.
    """
    try:
        from airflow.configuration import conf
    except Exception as error:
        raise XComGuardError(
            f"Airflow cannot be imported ({type(error).__name__}), "
            "so its XCom backend is not known."
        ) from error

    if backend is None:
        name = conf.get("core", "xcom_backend", fallback="") or "BaseXCom"
        is_object_storage = name == _OBJECT_STORAGE
    else:
        name = type_name(backend)
        names = [".".join(class_names(base)) for base in backend.__mro__]
        is_object_storage = _OBJECT_STORAGE in names
    pickling = conf.getboolean("core", "enable_xcom_pickling", fallback=False)
    if is_object_storage:
        threshold = conf.getint("common.io", "xcom_objectstorage_threshold", fallback=-1)
        if threshold < 0:  # the backend then keeps everything in the database
            return BackendInfo(name, False, None, pickling)
        return BackendInfo(name, True, threshold, pickling)
    is_default = name.rpartition(".")[2] == "BaseXCom" and name.startswith(("airflow.", "BaseXCom"))
    return BackendInfo(name, False if is_default else None, None, pickling)


def guard_xcom_backend(
    backend: type,
    *,
    guard: XComGuard | None = None,
    on_report: OnReport | None = None,
    **options: Any,
) -> type:
    """Return a subclass of an XCom backend that validates every value before it is stored.

    This covers all pushes of a deployment, including ``xcom_push`` in operators. It has no effect
    until you select it: put the class in a module that Airflow can import, for example
    ``plugins/xcom_backend.py``::

        from airflow.sdk.bases.xcom import BaseXCom  # Airflow 2: airflow.models.xcom
        from wisen_airflowxcomguard import guard_xcom_backend

        GuardedXCom = guard_xcom_backend(BaseXCom, max_bytes="256KiB", mode="warn")

    and set ``AIRFLOW__CORE__XCOM_BACKEND=xcom_backend.GuardedXCom``. Serialization, storage and
    reading stay those of ``backend``. For Airflow's object storage backend, the configured
    threshold is taken into account.
    """
    if not isinstance(backend, type) or not callable(getattr(backend, "serialize_value", None)):
        raise XComConfigurationError("backend must be a subclass of Airflow's BaseXCom")
    if getattr(backend, "_xcomguard", None) is not None:
        raise XComConfigurationError("the backend is guarded already")
    active = _build_guard(guard, options)
    if guard is None and active.policy.offload_threshold_bytes is None:
        policy = detect_backend(backend).apply_to(active.policy)
        active = XComGuard(policy, serializer=active.serializer, rules=active._custom_rules)

    def check(value: Any, key: str | None, task_id: str | None) -> None:
        label = f"XCom key {format_key(key).lstrip('.')} of task {format_key(task_id).lstrip('.')}"
        _check(active, value, label, on_report=on_report)

    base: Any = backend
    name = f"Guarded{backend.__name__}"
    namespace: dict[str, Any] = {
        "__doc__": f"{backend.__name__} that validates values before it stores them.",
        "__module__": __name__,
        "_xcomguard": active,
    }

    if _uses_store_value(backend):  # introduced during the life of Airflow 3

        def store_value(cls: Any, coordinate: Any, key: str, value: Any) -> Any:
            check(value, key, getattr(coordinate, "task_id", None))
            return super(guarded, cls).store_value(coordinate, key, value)

        namespace["store_value"] = classmethod(store_value)
    else:
        # Airflow 2 compares this signature with the one of BaseXCom.
        def serialize_value(
            value: Any,
            *,
            key: str | None = None,
            task_id: str | None = None,
            dag_id: str | None = None,
            run_id: str | None = None,
            map_index: int | None = None,
        ) -> Any:
            check(value, key, task_id)
            return base.serialize_value(
                value,
                key=key,
                task_id=task_id,
                dag_id=dag_id,
                run_id=run_id,
                map_index=map_index,
            )

        namespace["serialize_value"] = staticmethod(serialize_value)
    guarded: Any = type(backend)(name, (backend,), namespace)
    return guarded  # type: ignore[no-any-return]


def _uses_store_value(backend: type) -> bool:
    """Apply Airflow's rule: the hook that is defined closest to the class is used."""
    for base in backend.__mro__:
        if "store_value" in vars(base):
            return True
        if "serialize_value" in vars(base):
            return False
    return False
