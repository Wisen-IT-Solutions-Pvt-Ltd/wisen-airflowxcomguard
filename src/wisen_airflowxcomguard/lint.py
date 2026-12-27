"""Static search for risky XCom usage in DAG files. The files are parsed, never executed."""

from __future__ import annotations

import ast
import os
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .enums import Severity
from .exceptions import XComConfigurationError
from .redaction import clean_text
from .rules import recommend

IGNORE_COMMENT = "xcomguard: ignore"
_MAX_FILE_BYTES = 5 * 1024**2
_SKIPPED_FOLDERS = {"__pycache__", "node_modules", "site-packages", "build", "dist"}

_TABLE_METHODS = {
    "to_pandas",
    "toPandas",
    "get_pandas_df",
    "get_polars_df",
    "get_df",
    "fetch_pandas_all",
}
_BULK_METHODS = {
    "fetchall": "all rows of a query",
    "get_records": "all rows of a query",
    "readlines": "the contents of a file",
    "read": "the contents of a file",
    "read_text": "the contents of a file",
    "to_json": "a whole table",
    "to_csv": "a whole table",
    "to_dict": "a whole object or table",
    "json": "a complete HTTP response",
}
_TABLE_MODULES = {"pd", "pandas", "pl", "polars"}


@dataclass(frozen=True, order=True)
class LintFinding:
    """A risky statement in a file."""

    file: str
    line: int
    rule_id: str
    severity: Severity
    message: str
    recommendation: str

    def to_dict(self) -> dict[str, Any]:
        """Return the finding as JSON-compatible values."""
        return {
            "file": self.file,
            "line": self.line,
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "message": self.message,
            "recommendation": self.recommendation,
        }


Problem = tuple[str, Severity, str, str]


def _classify(node: ast.expr, names: dict[str, ast.expr], depth: int = 0) -> Problem | None:
    """Decide from the syntax whether an expression is risky as an XCom value."""
    if depth > 5:
        return None
    if isinstance(node, ast.Name) and node.id in names:
        known = {key: value for key, value in names.items() if key != node.id}
        return _classify(names[node.id], known, depth + 1)
    if isinstance(node, ast.Await):
        return _classify(node.value, names, depth + 1)
    if isinstance(node, ast.Lambda):
        text = "A lambda cannot be serialized."
        return "XCOM_SERIALIZATION_FAILED", Severity.ERROR, text, "return_data"
    if isinstance(node, ast.GeneratorExp):
        text = "A generator cannot be serialized."
        return "XCOM_GENERATOR_DETECTED", Severity.ERROR, text, "materialize"
    if isinstance(node, ast.Constant) and isinstance(node.value, bytes):
        text = "Airflow's default backend does not support bytes."
        return "XCOM_UNSUPPORTED_TYPE", Severity.ERROR, text, "store_file"
    if isinstance(node, ast.Call):
        return _classify_call(node)
    return None


def _classify_call(node: ast.Call) -> Problem | None:
    function = node.func
    if isinstance(function, ast.Name):
        if function.id == "open":
            text = "An open file cannot be serialized."
            return "XCOM_FILE_HANDLE_DETECTED", Severity.ERROR, text, "read_file"
        if function.id in ("map", "filter", "zip"):
            text = f"{function.id}() returns an iterator, which cannot be serialized."
            return "XCOM_GENERATOR_DETECTED", Severity.ERROR, text, "materialize"
        return None
    if not isinstance(function, ast.Attribute):
        return None
    name, owner = function.attr, function.value
    is_table = name in _TABLE_METHODS or (
        isinstance(owner, ast.Name)
        and owner.id in _TABLE_MODULES
        and (name.startswith("read_") or name in ("DataFrame", "concat", "merge"))
    )
    if is_table:
        text = f"The result of {name}() seems to be a table."
        return "XCOM_DATAFRAME_DETECTED", Severity.WARNING, text, "store_parquet"
    if name == "read_bytes":
        text = "read_bytes() returns bytes, which Airflow's default backend does not support."
        return "XCOM_UNSUPPORTED_TYPE", Severity.ERROR, text, "store_file"
    if name in _BULK_METHODS:
        text = f"{name}() can return {_BULK_METHODS[name]}, and its size is not limited."
        return "XCOM_PAYLOAD_WARNING", Severity.WARNING, text, "store_externally"
    return None


def _parts(node: ast.expr) -> Iterator[ast.expr]:
    """Yield an expression and the elements of dictionary, list and tuple literals in it."""
    yield node
    if isinstance(node, ast.Dict):
        for item in node.values:
            yield from _parts(item)
    elif isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        for item in node.elts:
            yield from _parts(item)
    elif isinstance(node, ast.IfExp):
        yield from _parts(node.body)
        yield from _parts(node.orelse)


def _decorator_name(node: ast.expr) -> str:
    """Return ``task`` for ``@task``, ``@task(...)``, ``@task.docker(...)`` or ``@x.task``."""
    if isinstance(node, ast.Call):
        node = node.func
    names = []
    while isinstance(node, ast.Attribute):
        names.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        names.append(node.id)
    for name in ("task", "guard_xcom"):
        if name in names:
            return name
    return ""


def _pushes_nothing(decorators: list[ast.expr]) -> bool:
    return any(
        keyword.arg == "do_xcom_push"
        and isinstance(keyword.value, ast.Constant)
        and keyword.value.value is False
        for decorator in decorators
        if isinstance(decorator, ast.Call)
        for keyword in decorator.keywords
    )


_FunctionNode = ast.FunctionDef | ast.AsyncFunctionDef


def _own_nodes(function: _FunctionNode) -> list[ast.AST]:
    """Return the nodes of a function without nested functions, in source order."""
    result: list[ast.AST] = []
    stack: list[ast.AST] = list(reversed(function.body))
    while stack:
        node = stack.pop()
        result.append(node)
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda, ast.ClassDef)):
            stack.extend(reversed(list(ast.iter_child_nodes(node))))
    return result


def _pushed_value(node: ast.AST) -> ast.expr | None:
    """Return the value argument of ``x.xcom_push(...)``."""
    if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
        return None
    if node.func.attr != "xcom_push":
        return None
    for keyword in node.keywords:
        if keyword.arg == "value":
            return keyword.value
    return node.args[1] if len(node.args) > 1 else None


def _check_function(function: _FunctionNode) -> Iterator[tuple[int, Problem]]:
    order = [_decorator_name(item) for item in function.decorator_list]
    is_task = "task" in order
    if is_task and "guard_xcom" in order and order.index("guard_xcom") < order.index("task"):
        text = "@guard_xcom has no access to the return value above @task. Write it below."
        line = function.decorator_list[order.index("guard_xcom")].lineno
        yield line, ("XCOM_DECORATOR_ORDER", Severity.ERROR, text, "swap_decorators")
    returns_xcom = is_task and not _pushes_nothing(function.decorator_list)
    names: dict[str, ast.expr] = {}
    for node in _own_nodes(function):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    names[target.id] = node.value
        elif isinstance(node, (ast.AnnAssign, ast.NamedExpr)):
            if isinstance(node.target, ast.Name) and node.value is not None:
                names[node.target.id] = node.value
        elif isinstance(node, (ast.Yield, ast.YieldFrom)) and returns_xcom:
            text = "A task function with yield returns a generator, which cannot be serialized."
            problem = ("XCOM_GENERATOR_DETECTED", Severity.ERROR, text, "materialize")
            yield node.lineno, problem
        value = _pushed_value(node)
        if isinstance(node, ast.Return) and returns_xcom:
            value = node.value
        if value is not None:
            for part in _parts(value):
                found = _classify(part, names)
                if found:
                    yield part.lineno, found


def lint_source(source: str | bytes, file: str = "<string>") -> list[LintFinding]:
    """Return the risky statements in the source code of a DAG file."""
    name = clean_text(file, 1000)
    try:
        tree = ast.parse(source, filename=name)
    except (SyntaxError, ValueError, RecursionError, MemoryError) as error:
        line = getattr(error, "lineno", None) or 1
        text = f"The file cannot be parsed ({type(error).__name__})."
        return [LintFinding(name, line, "XCOM_LINT_SYNTAX", Severity.ERROR, text, "Correct it.")]
    text = source.decode("utf-8", "replace") if isinstance(source, bytes) else source
    lines = text.splitlines()
    result = set()
    for function in ast.walk(tree):
        if not isinstance(function, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for line, (rule_id, severity, message, action) in _check_function(function):
            if line <= len(lines) and IGNORE_COMMENT in lines[line - 1]:
                continue
            advice = (
                "Swap the two decorators."
                if action == "swap_decorators"
                else recommend(action).text
            )
            result.add(LintFinding(name, line, rule_id, severity, message, advice))
    return sorted(result)


def _python_files(path: Path) -> Iterator[Path]:
    if path.is_file():
        yield path
        return
    if not path.is_dir():
        raise XComConfigurationError(f"{clean_text(str(path))}: no such file or folder")
    for folder, folders, files in os.walk(path):
        folders[:] = sorted(
            name for name in folders if name not in _SKIPPED_FOLDERS and not name.startswith(".")
        )
        for name in sorted(files):
            if name.endswith(".py"):
                yield Path(folder, name)


def lint_paths(paths: Iterable[str | os.PathLike[str]]) -> tuple[list[LintFinding], int]:
    """Check files and folders. Return the findings and the number of files."""
    findings: list[LintFinding] = []
    count = 0
    for path in paths:
        for file in _python_files(Path(path)):
            count += 1
            try:
                with file.open("rb") as stream:
                    source = stream.read(_MAX_FILE_BYTES + 1)
            except OSError as error:
                raise XComConfigurationError(
                    f"{clean_text(str(file))}: {error.strerror or 'cannot be read'}"
                ) from None
            if len(source) > _MAX_FILE_BYTES:
                raise XComConfigurationError(f"{clean_text(str(file))}: the file is too large")
            findings.extend(lint_source(source, file.as_posix()))
    return findings, count
