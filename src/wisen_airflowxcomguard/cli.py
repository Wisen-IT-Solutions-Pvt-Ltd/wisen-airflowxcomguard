"""Command line interface."""

from __future__ import annotations

import argparse
import json
import os
import platform
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any, NoReturn

from ._version import __version__
from .config import SERIALIZERS, resolve_settings
from .enums import GuardMode, Severity
from .exceptions import (
    XComAuditConnectionError,
    XComAuditError,
    XComConfigurationError,
    XComGuardError,
)
from .policy import PRESET_PURPOSES, PRESETS, XComPolicy, preset
from .sizes import format_size, parse_size

EXIT_OK = 0
EXIT_VIOLATION = 1
EXIT_USAGE = 2
EXIT_INPUT = 3
EXIT_CONNECTION = 4
EXIT_INTERNAL = 5
_DEFAULT_CONFIG = "xcomguard.toml"
_COLORS = {"ERROR": "31", "WARNING": "33", "INVALID": "31", "INCOMPLETE": "33", "VALID": "32"}


class InputError(Exception):
    """The input is not usable."""


class _Parser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        self.print_usage(sys.stderr)
        self.exit(EXIT_USAGE, f"{self.prog}: error: {message}\n")


def _build_parser() -> argparse.ArgumentParser:
    parser = _Parser(
        prog="xcomguard",
        description="Inspect Airflow XCom payloads before they cause problems.",
        epilog="Exit codes: 0 no blocking violation, 1 policy violation, 2 invalid arguments or "
        "configuration, 3 invalid input, 4 connection or authentication failure, 5 internal error.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    output = _Parser(add_help=False)
    output.add_argument("--format", choices=("text", "json", "markdown"), default="text")
    output.add_argument("--output", metavar="FILE", help="write the report to a file")
    output.add_argument("--no-color", action="store_true", help="do not use colors")
    output.add_argument("--verbose", action="store_true", help="show more details")

    options = _Parser(add_help=False)
    options.add_argument("--config", metavar="FILE", help=f"TOML file (default: {_DEFAULT_CONFIG})")
    options.add_argument("--policy", help=f"preset: {', '.join(PRESETS)}")
    options.add_argument("--max-bytes", metavar="SIZE", help="for example 48KiB")
    options.add_argument("--warning-bytes", metavar="SIZE")
    options.add_argument(
        "--fail-on",
        metavar="LEVEL",
        help="exit with 1 for findings of this severity (info, warning, error) or for a rule ID",
    )
    options.add_argument("--detect-secrets", action=argparse.BooleanOptionalAction, default=None)

    payload = _Parser(add_help=False)
    payload.add_argument("file", help="JSON file, or - for standard input")
    payload.add_argument("--max-depth", type=int, metavar="N")
    payload.add_argument("--max-items", type=int, metavar="N", help="items in a collection")
    payload.add_argument("--max-input-bytes", metavar="SIZE", default="64MiB")
    payload.add_argument("--mode", choices=[item.value for item in GuardMode])
    payload.add_argument("--serializer", choices=SERIALIZERS)
    payload.add_argument("--breakdown", action="store_true", help="show the largest fields")
    payload.add_argument("--top", type=int, default=10, metavar="N", help="rows in the breakdown")
    payload.add_argument("--disable-rule", action="append", metavar="ID")

    parents = [payload, options, output]
    commands.add_parser(
        "inspect", parents=parents, help="report on a JSON payload; fails only with --fail-on"
    )
    commands.add_parser(
        "validate", parents=parents, help="fail if a JSON payload violates the policy"
    )
    lint = commands.add_parser(
        "lint", parents=[output], help="search DAG files for risky XCom usage without running them"
    )
    lint.add_argument("paths", nargs="+", metavar="PATH", help="Python file or folder")
    lint.add_argument("--fail-on", choices=("warning", "error", "never"), default="error")
    audit = commands.add_parser(
        "audit", parents=[options, output], help="audit XCom metadata from a file or from Airflow"
    )
    source = audit.add_mutually_exclusive_group(required=True)
    source.add_argument("--snapshot", metavar="FILE", help="JSON inventory, or -")
    source.add_argument(
        "--base-url",
        metavar="URL",
        help="address of Airflow; the credentials come from XCOMGUARD_AIRFLOW_TOKEN, or "
        "XCOMGUARD_AIRFLOW_USERNAME and XCOMGUARD_AIRFLOW_PASSWORD",
    )
    audit.add_argument("--dag-id")
    audit.add_argument("--run-id")
    audit.add_argument("--task-id")
    audit.add_argument("--max-entries", type=int, default=10_000, metavar="N")
    audit.add_argument("--max-entries-per-task", type=int, default=100, metavar="N")
    commands.add_parser("rules", parents=[output], help="list the rules")
    commands.add_parser("policies", parents=[output], help="list the presets")
    commands.add_parser(
        "doctor", parents=[output], help="show versions, Airflow's XCom backend and configuration"
    )
    return parser


def _read(name: str, limit: int) -> bytes:
    try:
        if name == "-":
            data = sys.stdin.buffer.read(limit + 1)
        else:
            with Path(name).open("rb") as stream:
                data = stream.read(limit + 1)
    except OSError as error:
        raise InputError(f"{name}: {error.strerror or 'cannot be read'}") from None
    if len(data) > limit:
        raise InputError(f"the input is larger than {format_size(limit)} (--max-input-bytes)")
    return data


def _load_json(name: str, limit: int) -> Any:
    data = _read(name, limit)
    try:
        return json.loads(data)
    except json.JSONDecodeError as error:
        text = f"{error.msg}, line {error.lineno}, column {error.colno}"
        raise InputError(f"the input is not valid JSON: {text}") from None
    except RecursionError:
        raise InputError("the input is nested too deeply") from None
    except ValueError:  # wrong encoding, or an integer with too many digits
        raise InputError("the input cannot be decoded") from None


def _settings(args: argparse.Namespace) -> tuple[XComPolicy, str]:
    explicit: dict[str, Any] = {}
    names = {
        "policy": "policy",
        "max_bytes": "max_bytes",
        "warning_bytes": "warning_bytes",
        "max_depth": "max_depth",
        "max_items": "max_collection_items",
        "mode": "mode",
        "serializer": "serializer",
        "detect_secrets": "detect_secrets",
        "disable_rule": "disabled_rules",
    }
    for source, target in names.items():
        value = getattr(args, source, None)
        if value is not None:
            explicit[target] = value
    if args.fail_on:
        if args.fail_on.upper() in Severity.__members__:
            explicit["fail_on"] = args.fail_on
        elif args.fail_on.upper().startswith("XCOM_"):
            explicit["fail_rules"] = [args.fail_on.upper()]
        else:
            raise XComConfigurationError("--fail-on needs info, warning, error or a rule ID")
    config = args.config
    if (
        config is None
        and not os.environ.get("XCOMGUARD_CONFIG")
        and Path(_DEFAULT_CONFIG).is_file()
    ):
        config = _DEFAULT_CONFIG
    if args.command == "validate" and "mode" not in explicit:
        explicit["mode"] = "strict"
    return resolve_settings(explicit, config=config)


def _payload(args: argparse.Namespace) -> tuple[str, int]:
    from .guard import XComGuard

    policy, serializer = _settings(args)
    limit = parse_size(args.max_input_bytes, name="--max-input-bytes")
    guard = XComGuard(policy, serializer=serializer)
    report = guard.inspect(_load_json(args.file, limit))
    enforced = args.command == "validate" and guard.mode is GuardMode.STRICT
    failed = report.should_block and (enforced or bool(args.fail_on))
    code = EXIT_VIOLATION if failed else EXIT_OK
    if args.format == "json":
        return report.to_json(), code
    if args.format == "markdown":
        return report.to_markdown(), code
    text = report.to_text()
    if args.breakdown:
        text += "\n\n" + report.breakdown(args.top)
    if args.verbose:
        numbers = report.metrics.to_dict().items()
        text += "\n\nMetrics\n" + "\n".join(f"  {k}: {v}" for k, v in numbers if v is not None)
    return text, code


def _lint(args: argparse.Namespace) -> tuple[str, int]:
    from .formatters import escape_markdown, lint_text
    from .lint import lint_paths

    findings, files = lint_paths(args.paths)
    failed = args.fail_on != "never" and any(
        item.severity.rank >= Severity(args.fail_on.upper()).rank for item in findings
    )
    code = EXIT_VIOLATION if failed else EXIT_OK
    if args.format == "json":
        content = {"files": files, "findings": [item.to_dict() for item in findings]}
        return json.dumps(content, indent=2), code
    text = lint_text(findings, files)
    if args.format == "markdown":
        text = "\n".join(f"- {escape_markdown(line)}" for line in text.splitlines())
    return text, code


def _audit(args: argparse.Namespace) -> tuple[str, int]:
    from .audit import MAX_SNAPSHOT_BYTES, XComAuditor, audit_entries, parse_snapshot

    policy, _ = _settings(args)
    if args.snapshot:
        try:
            entries, values = parse_snapshot(_read(args.snapshot, MAX_SNAPSHOT_BYTES))
        except XComAuditError as error:
            raise InputError(str(error)) from None
        notes = [f"{values} entries contain a value, which was ignored."] if values else []
        report = audit_entries(
            entries,
            policy,
            source="standard input" if args.snapshot == "-" else Path(args.snapshot).name,
            max_entries_per_task=args.max_entries_per_task,
            notes=notes,
        )
    else:
        if not args.dag_id or not args.run_id:
            raise XComConfigurationError("--base-url needs --dag-id and --run-id")
        report = XComAuditor(
            args.base_url,
            os.environ.get("XCOMGUARD_AIRFLOW_TOKEN") or None,
            username=os.environ.get("XCOMGUARD_AIRFLOW_USERNAME") or None,
            password=os.environ.get("XCOMGUARD_AIRFLOW_PASSWORD") or None,
            max_entries=args.max_entries,
            policy=policy,
        ).scan(
            args.dag_id,
            args.run_id,
            args.task_id,
            max_entries_per_task=args.max_entries_per_task,
        )
    failed = False
    if args.fail_on:
        failed = any(
            item.severity.rank >= Severity(policy.fail_on).rank or item.rule_id in policy.fail_rules
            for item in report.findings
        )
    formats = {"json": report.to_json, "markdown": report.to_markdown, "text": report.to_text}
    return formats[args.format](), EXIT_VIOLATION if failed else EXIT_OK


def _listing(args: argparse.Namespace, header: Sequence[str], rows: list[Sequence[str]]) -> str:
    from .formatters import _markdown_table

    if args.format == "json":
        keys = [name.lower().replace(" ", "_") for name in header]
        return json.dumps([dict(zip(keys, row, strict=True)) for row in rows], indent=2)
    if args.format == "markdown":
        return "\n".join(_markdown_table(header, rows))
    widths = [max(len(row[i]) for row in [header, *rows]) for i in range(len(header))]
    lines = [
        "  ".join(cell.ljust(width) for cell, width in zip(row, widths, strict=True)).rstrip()
        for row in [header, *rows]
    ]
    return "\n".join([lines[0], "-" * max(map(len, lines)), *lines[1:]])


def _rules(args: argparse.Namespace) -> tuple[str, int]:
    from .rules import list_rules

    rows: list[Sequence[str]] = [(name, level.value, text) for name, level, text in list_rules()]
    return _listing(args, ("Rule", "Severity", "Purpose"), rows), EXIT_OK


def _policies(args: argparse.Namespace) -> tuple[str, int]:
    rows: list[Sequence[str]] = []
    for name, purpose in PRESET_PURPOSES.items():
        policy = preset(name)
        limit = format_size(policy.max_limit)
        rows.append((name, limit, GuardMode(policy.mode).value, purpose))
    return _listing(args, ("Policy", "Maximum", "Mode", "Purpose"), rows), EXIT_OK


def _doctor(args: argparse.Namespace) -> tuple[str, int]:
    from importlib.util import find_spec

    from .integrations import detect_backend
    from .serializers import airflow_version, get_serializer

    airflow = airflow_version()
    rows: list[Sequence[str]] = [
        ("wisen-airflowxcomguard", __version__),
        ("Python", platform.python_version()),
        ("Apache Airflow", airflow or "not installed (not needed for standalone checks)"),
        ("Serializer for 'auto'", get_serializer("auto").name),
        *[
            (name, "available" if find_spec(name) else "not installed")
            for name in ("pandas", "numpy")
        ],
    ]
    if airflow:
        try:
            info = detect_backend()
        except XComGuardError as error:
            rows.append(("XCom backend", f"unknown: {error}"))
        else:
            rows.append(("XCom backend", info.class_name))
            offloads = {True: "yes", False: "no", None: "unknown for this backend"}[info.offloads]
            if info.threshold_bytes is not None:
                offloads += f", from {format_size(info.threshold_bytes)}"
            rows.append(("Moves large values to storage", offloads))
            if info.pickling:
                rows.append(
                    (
                        "Warning",
                        "enable_xcom_pickling is on: values are pickled, so measured sizes do not "
                        "apply, and loading them can run code",
                    )
                )
    variables = sorted(
        name
        for name in os.environ
        if name.startswith("XCOMGUARD_") and not name.startswith("XCOMGUARD_AIRFLOW_")
    )
    rows.append(("Environment variables", ", ".join(variables) or "none"))
    try:
        policy, _ = resolve_settings()
        limits = f"{format_size(policy.max_limit)}, mode {GuardMode(policy.mode).value}"
        rows.append(("Effective policy", limits))
    except XComConfigurationError as error:
        rows.append(("Effective policy", f"invalid: {error}"))
        return _listing(args, ("Check", "Result"), rows), EXIT_USAGE
    return _listing(args, ("Check", "Result"), rows), EXIT_OK


def _colorize(text: str) -> str:
    lines = []
    for original in text.split("\n"):
        line = original
        for word, code in _COLORS.items():
            for start in (f"[{word}]", f"Status: {word}"):
                if line.startswith(start):
                    line = f"\x1b[{code}m{start}\x1b[0m{line[len(start) :]}"
        lines.append(line)
    return "\n".join(lines)


def _emit(args: argparse.Namespace, text: str) -> None:
    if args.output:
        try:
            Path(args.output).write_text(text.rstrip("\n") + "\n", encoding="utf-8")
        except OSError as error:
            raise XComConfigurationError(
                f"{args.output}: {error.strerror or 'cannot be written'}"
            ) from None
        return
    use_color = args.format == "text" and not args.no_color and not os.environ.get("NO_COLOR")
    if use_color and sys.stdout.isatty():
        text = _colorize(text)
    encoding = sys.stdout.encoding or "utf-8"
    print(text.rstrip("\n").encode(encoding, "backslashreplace").decode(encoding))


_COMMANDS = {
    "inspect": _payload,
    "validate": _payload,
    "lint": _lint,
    "audit": _audit,
    "rules": _rules,
    "policies": _policies,
    "doctor": _doctor,
}


def main(argv: Sequence[str] | None = None) -> int:
    """Run the command line interface and return the exit code."""
    args = _build_parser().parse_args(argv)
    try:
        text, code = _COMMANDS[args.command](args)
        _emit(args, text)
    except InputError as error:
        message, code = str(error), EXIT_INPUT
    except XComConfigurationError as error:
        message, code = str(error), EXIT_USAGE
    except XComAuditConnectionError as error:
        message, code = str(error), EXIT_CONNECTION
    except XComGuardError as error:
        message, code = str(error), EXIT_INPUT
    except BrokenPipeError:  # for example "xcomguard rules | head"
        sys.stdout = open(os.devnull, "w", encoding="utf-8")  # noqa: SIM115
        return EXIT_OK
    except Exception as error:
        if args.verbose:
            raise
        message, code = f"unexpected {type(error).__name__} (use --verbose)", EXIT_INTERNAL
    else:
        return code
    print(f"xcomguard: error: {message}", file=sys.stderr)
    return code
