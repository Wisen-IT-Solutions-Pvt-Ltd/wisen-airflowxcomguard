"""Text, JSON and Markdown output."""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Sequence
from typing import TYPE_CHECKING, Any

from .enums import GuardMode, MeasurementType
from .sizes import format_size

if TYPE_CHECKING:
    from .audit import AuditReport
    from .lint import LintFinding
    from .models import InspectionReport

_MARKDOWN = re.compile(r"([\\`*_\[\]<>|#&~])")


def to_json(report: Any, *, indent: int | None = 2) -> str:
    """Return ``report.to_dict()`` as ASCII-only JSON."""
    return json.dumps(report.to_dict(), indent=indent, allow_nan=False)


def _title(text: str) -> list[str]:
    return [text, "=" * len(text), ""]


def _table(header: Sequence[str], rows: Iterable[Sequence[object]]) -> list[str]:
    """Return aligned columns. All but the first are right-aligned."""
    cells = [[str(cell) for cell in row] for row in rows]
    widths = [max(len(row[i]) for row in [list(header), *cells]) for i in range(len(header))]

    def line(row: Sequence[str]) -> str:
        first = row[0].ljust(widths[0])
        rest = (cell.rjust(width) for cell, width in zip(row[1:], widths[1:], strict=True))
        return "  ".join([first, *rest]).rstrip()

    return [line(header), "-" * (sum(widths) + 2 * (len(widths) - 1)), *map(line, cells)]


def _size(report: InspectionReport) -> str:
    text = format_size(report.size_bytes)
    if report.measurement_type is MeasurementType.BOUNDED:
        text = f"at least {text}"
    return f"{text} ({report.measurement_type.value})"


def _effect(report: InspectionReport) -> str:
    """Explain what the mode does with this result."""
    if not report.should_block:
        return ""
    return {
        GuardMode.STRICT: "strict mode rejects this payload",
        GuardMode.WARN: "warn mode lets it pass",
        GuardMode.OBSERVE: "observe mode lets it pass",
    }[report.mode]


def _summary(report: InspectionReport) -> list[tuple[str, str]]:
    effect = _effect(report)
    rows = [
        ("Payload type", report.payload_type),
        ("Serializer", report.serialization.strategy),
        ("Serialized size", _size(report)),
        ("Warning threshold", format_size(report.policy.warning_limit)),
        ("Policy limit", format_size(report.policy.max_limit)),
    ]
    if report.offloaded:
        rows[-2:] = [("Object storage limit", format_size(report.size_limit))]
        rows.append(("Stored in", "object storage, the database keeps a reference"))
    if report.percent_of_limit is not None:
        rows.append(("Used", f"{report.percent_of_limit}% of the limit"))
    if report.metrics.mapping_items is not None:
        rows.append(("Mapping items", str(report.metrics.mapping_items)))
    if report.metrics.aggregate_bytes is not None:
        rows.append(("Projected volume", format_size(report.metrics.aggregate_bytes)))
    if not report.inspection_complete:
        rows.append(("Inspection", "incomplete"))
    rows.append(("Status", report.status.value.upper() + (f" ({effect})" if effect else "")))
    return rows


def report_text(report: InspectionReport) -> str:
    """Format an inspection report for a terminal or log."""
    lines = _title("XCOM PAYLOAD VALIDATION")
    lines += [f"{name}: {value}" for name, value in _summary(report)]
    for item in report.findings:
        lines += ["", f"[{item.severity.value}] {item.rule_id}", f"  Object path: {item.path}"]
        if item.object_type:
            lines.append(f"  Object type: {item.object_type}")
        guess = " (heuristic)" if item.heuristic else ""
        lines.append(f"  Finding: {item.message}{guess}")
        lines.append(f"  Recommendation: {item.recommendation.text}")
    if not report.findings:
        lines += ["", "No findings."]
    return "\n".join(lines)


def breakdown_text(report: InspectionReport, top: int, *, kind: str | None, nested: bool) -> str:
    """Format the largest parts of a payload."""
    lines = _title("PAYLOAD SIZE BREAKDOWN")
    items = report.top_contributors(top, kind=kind, nested=nested)
    if not items:
        return "\n".join([*lines, "The payload has no separate parts to show."])
    lines += _table(
        ("Field", "Size", "Share"),
        [
            (
                item.path,
                format_size(item.size_bytes),
                "in memory" if item.kind == "binary" else f"{item.percent}%",
            )
            for item in items
        ],
    )
    lines += ["", f"Largest contributor: {items[0].path}"]
    lines.append("Names and separators are not included, so the sizes add up to less than 100%.")
    return "\n".join(lines)


def escape_markdown(text: object) -> str:
    """Escape text so that it cannot create links, HTML or table cells."""
    return _MARKDOWN.sub(r"\\\1", str(text))


def _markdown_table(header: Sequence[str], rows: Iterable[Sequence[object]]) -> list[str]:
    lines = [f"| {' | '.join(header)} |", "|" + "---|" * len(header)]
    lines += [f"| {' | '.join(escape_markdown(cell) for cell in row)} |" for row in rows]
    return lines


def report_markdown(report: InspectionReport) -> str:
    """Format an inspection report as Markdown."""
    lines = ["## XCom payload validation", ""]
    lines += _markdown_table(("Property", "Value"), _summary(report))
    if report.findings:
        lines += ["", "### Findings", ""]
        lines += _markdown_table(
            ("Severity", "Rule", "Path", "Finding", "Recommendation"),
            [
                (x.severity.value, x.rule_id, x.path, x.message, x.recommendation.text)
                for x in report.findings
            ],
        )
    parts = report.top_contributors()
    if parts:
        lines += ["", "### Largest fields", ""]
        lines += _markdown_table(
            ("Field", "Size"), [(x.path, format_size(x.size_bytes)) for x in parts]
        )
    return "\n".join(lines) + "\n"


def _audit_summary(report: AuditReport) -> list[tuple[str, str]]:
    known = format_size(report.known_bytes)
    if report.entries_without_size:
        known = f"{known} (entries without a known size: {report.entries_without_size})"
    if report.entries_without_size == report.total_entries:
        known = "unknown"
    return [
        ("Source", report.source),
        ("Total XCom entries", str(report.total_entries)),
        ("Recorded size", known),
        *[("Note", note) for note in report.notes],
    ]


def audit_text(report: AuditReport) -> str:
    """Format an audit report for a terminal."""
    lines = _title("XCOM AUDIT REPORT")
    lines += [f"{name}: {value}" for name, value in _audit_summary(report)]
    if report.tasks:
        rows = [
            (
                f"{x.dag_id}.{x.task_id}",
                x.entries,
                x.keys,
                x.runs,
                "unknown" if x.entries_without_size == x.entries else format_size(x.known_bytes),
            )
            for x in report.tasks[:20]
        ]
        lines += ["", *_table(("Task", "Entries", "Keys", "Runs", "Size"), rows)]
        if len(report.tasks) > 20:
            lines.append(f"... and {len(report.tasks) - 20} more tasks")
    lines += ["", "FINDINGS", "--------"]
    for item in report.findings:
        lines += [
            "",
            f"[{item.severity.value}] {item.rule_id}",
            f"  Task: {item.dag_id}.{item.task_id}",
            f"  Finding: {item.message}",
            f"  Recommendation: {item.recommendation}",
        ]
    if not report.findings:
        lines.append("None.")
    return "\n".join(lines)


def audit_markdown(report: AuditReport) -> str:
    """Format an audit report as Markdown."""
    lines = ["## XCom audit", "", *_markdown_table(("Property", "Value"), _audit_summary(report))]
    if report.findings:
        rows = [
            (x.severity.value, f"{x.dag_id}.{x.task_id}", x.message, x.recommendation)
            for x in report.findings
        ]
        lines += ["", "### Findings", ""]
        lines += _markdown_table(("Severity", "Task", "Finding", "Recommendation"), rows)
    return "\n".join(lines) + "\n"


def lint_text(findings: Sequence[LintFinding], files: int) -> str:
    """Format linter findings, one per line, as ``file:line: RULE message``."""
    lines = [
        f"{x.file}:{x.line}: {x.severity.value} {x.rule_id} {x.message} {x.recommendation}"
        for x in findings
    ]
    return "\n".join([*lines, f"Findings: {len(findings)}, files: {files}."])
