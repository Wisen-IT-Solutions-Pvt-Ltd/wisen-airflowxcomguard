"""Read-only audit of XCom metadata, from a file or from the Airflow REST API.

Airflow's API lists XCom entries without their size. The auditor never requests the values to find
it out. Sizes are only known if a snapshot file contains them.
"""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any
from urllib.parse import quote, urlencode, urlsplit

from .enums import Severity
from .exceptions import XComAuditConnectionError, XComAuditError, XComConfigurationError
from .models import SCHEMA_VERSION
from .policy import XComPolicy
from .redaction import clean_text, find_credential
from .secrets import SecretDetector
from .sizes import format_size

MAX_SNAPSHOT_BYTES = 256 * 1024**2
_MAX_RESPONSE_BYTES = 32 * 1024**2


@dataclass(frozen=True)
class XComEntry:
    """Metadata of one stored XCom. The value is never kept."""

    dag_id: str
    task_id: str
    key: str
    run_id: str | None = None
    map_index: int = -1
    timestamp: str | None = None
    size_bytes: int | None = None


@dataclass(frozen=True)
class AuditFinding:
    """A noteworthy fact about a task."""

    rule_id: str
    severity: Severity
    dag_id: str
    task_id: str
    message: str
    recommendation: str
    details: Mapping[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Return the finding as JSON-compatible values."""
        return {
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "dag_id": self.dag_id,
            "task_id": self.task_id,
            "message": self.message,
            "recommendation": self.recommendation,
            "details": dict(self.details),
        }


@dataclass(frozen=True)
class TaskUsage:
    """Stored XComs of one task over all runs in the audit."""

    dag_id: str
    task_id: str
    entries: int
    keys: int
    runs: int
    mapped_instances: int
    known_bytes: int
    entries_without_size: int
    largest_bytes: int | None
    first_timestamp: str | None
    last_timestamp: str | None


@dataclass(frozen=True)
class AuditReport:
    """Result of an audit."""

    source: str
    total_entries: int
    known_bytes: int
    entries_without_size: int
    tasks: tuple[TaskUsage, ...]
    findings: tuple[AuditFinding, ...]
    complete: bool = True
    """``False`` if not all entries were read because of ``max_entries``."""
    notes: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """Return the report as JSON-compatible values."""
        return {
            "schema_version": SCHEMA_VERSION,
            "source": self.source,
            "total_entries": self.total_entries,
            "known_bytes": self.known_bytes,
            "entries_without_size": self.entries_without_size,
            "complete": self.complete,
            "notes": list(self.notes),
            "tasks": [vars(item).copy() for item in self.tasks],
            "findings": [item.to_dict() for item in self.findings],
        }

    def to_json(self, *, indent: int | None = 2) -> str:
        """Return the report as JSON text."""
        from .formatters import to_json

        return to_json(self, indent=indent)

    def to_text(self) -> str:
        """Return the report as plain text."""
        from .formatters import audit_text

        return audit_text(self)

    def to_markdown(self) -> str:
        """Return the report as Markdown."""
        from .formatters import audit_markdown

        return audit_markdown(self)


def parse_snapshot(data: bytes) -> tuple[list[XComEntry], int]:
    """Read an inventory file. Return the entries and how many of them contained a value.

    Accepted is a JSON list of entries, or an object with the list in ``entries`` or in
    ``xcom_entries``, which is the format of Airflow's REST API. Values are ignored.
    """
    if len(data) > MAX_SNAPSHOT_BYTES:
        raise XComAuditError(f"the snapshot is larger than {format_size(MAX_SNAPSHOT_BYTES)}")
    try:
        content = json.loads(data)
    except (ValueError, RecursionError):
        raise XComAuditError("the snapshot is not valid JSON") from None
    if isinstance(content, dict):
        content = content.get("entries", content.get("xcom_entries"))
    if not isinstance(content, list):
        raise XComAuditError("the snapshot needs a list of entries")
    values = sum(1 for item in content if isinstance(item, dict) and "value" in item)
    return [_entry(item, number) for number, item in enumerate(content)], values


def _entry(item: Any, number: int, run_id: str | None = None) -> XComEntry:
    if not isinstance(item, dict):
        raise XComAuditError(f"entry {number} is not an object")
    texts = {}
    for name in ("dag_id", "task_id", "key"):
        value = item.get(name)
        if not isinstance(value, str) or not value:
            raise XComAuditError(f"entry {number} needs the text field {name}")
        texts[name] = value
    run = item.get("run_id", item.get("dag_run_id", run_id))
    map_index = item.get("map_index", -1)
    size, timestamp = item.get("size_bytes"), item.get("timestamp")
    if map_index is None:
        map_index = -1
    for name, value in (("map_index", map_index), ("size_bytes", size)):
        if value is not None and (isinstance(value, bool) or not isinstance(value, int)):
            raise XComAuditError(f"entry {number}: {name} must be a whole number")
    if size is not None and size < 0:
        raise XComAuditError(f"entry {number}: size_bytes must not be negative")
    if timestamp is not None:
        try:
            datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
        except (AttributeError, ValueError):
            raise XComAuditError(f"entry {number}: timestamp is not an ISO 8601 time") from None
    if run is not None and not isinstance(run, str):
        raise XComAuditError(f"entry {number}: run_id must be a text")
    return XComEntry(**texts, run_id=run, map_index=map_index, timestamp=timestamp, size_bytes=size)


def _time(value: str) -> datetime:
    result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return result.astimezone() if result.tzinfo is None else result


def audit_entries(
    entries: Iterable[XComEntry],
    policy: XComPolicy | None = None,
    *,
    source: str = "snapshot",
    max_entries_per_task: int = 100,
    complete: bool = True,
    notes: Iterable[str] = (),
) -> AuditReport:
    """Summarize entries per task and report conspicuous ones.

    ``max_entries_per_task`` applies to one run of a task, including all mapped instances.
    """
    policy = policy or XComPolicy()
    if max_entries_per_task < 1:
        raise XComConfigurationError("max_entries_per_task must be at least 1")
    groups: dict[tuple[str, str], list[XComEntry]] = {}
    for entry in entries:
        groups.setdefault((entry.dag_id, entry.task_id), []).append(entry)
    detector = SecretDetector(policy)
    findings: list[AuditFinding] = []
    usage: list[TaskUsage] = []
    for (dag_id, task_id), items in sorted(groups.items()):
        findings += _audit_task(dag_id, task_id, items, policy, detector, max_entries_per_task)
        sizes = [item.size_bytes for item in items if item.size_bytes is not None]
        times = sorted((item.timestamp for item in items if item.timestamp), key=_time)
        usage.append(
            TaskUsage(
                dag_id=clean_text(dag_id),
                task_id=clean_text(task_id),
                entries=len(items),
                keys=len({item.key for item in items}),
                runs=len({item.run_id for item in items if item.run_id}),
                mapped_instances=len(
                    {(item.run_id, item.map_index) for item in items if item.map_index >= 0}
                ),
                known_bytes=sum(sizes),
                entries_without_size=len(items) - len(sizes),
                largest_bytes=max(sizes, default=None),
                first_timestamp=times[0] if times else None,
                last_timestamp=times[-1] if times else None,
            )
        )
    usage.sort(key=lambda item: (-item.known_bytes, -item.entries, item.dag_id, item.task_id))
    findings.sort(key=lambda item: -item.severity.rank)
    return AuditReport(
        source=clean_text(source),
        total_entries=sum(item.entries for item in usage),
        known_bytes=sum(item.known_bytes for item in usage),
        entries_without_size=sum(item.entries_without_size for item in usage),
        tasks=tuple(usage),
        findings=tuple(findings),
        complete=complete,
        notes=tuple(notes),
    )


def _audit_task(
    dag_id: str,
    task_id: str,
    items: list[XComEntry],
    policy: XComPolicy,
    detector: SecretDetector,
    max_entries: int,
) -> list[AuditFinding]:
    result = []

    def report(rule_id: str, severity: Severity, message: str, advice: str, **details: Any) -> None:
        names = clean_text(dag_id), clean_text(task_id)
        result.append(AuditFinding(rule_id, severity, *names, message, advice, details))

    large = [item for item in items if (item.size_bytes or 0) > policy.max_limit]
    if large:
        largest = max(item.size_bytes or 0 for item in large)
        report(
            "XCOM_AUDIT_LARGE_ENTRY",
            Severity.ERROR,
            f"Entries larger than {format_size(policy.max_limit)}: {len(large)}. The largest has "
            f"{format_size(largest)}.",
            "Store the data externally and pass a reference.",
            entries=len(large),
            largest_bytes=largest,
            limit=policy.max_limit,
        )
    run, count = Counter(item.run_id for item in items).most_common(1)[0]
    if count > max_entries:
        mapped = len({item.map_index for item in items if item.run_id == run})
        report(
            "XCOM_AUDIT_MANY_ENTRIES",
            Severity.WARNING,
            f"One run has {count} entries in {mapped} task instances, more than {max_entries}.",
            "Combine keys, or map over batches instead of single items.",
            entries=count,
            limit=max_entries,
        )
    # Airflow replaces the row of a key, so repeated writes are visible only in a history.
    # Since version 3.4 every attempt of a task has its own rows.
    identities = Counter((x.run_id, x.map_index, x.key) for x in items if x.run_id is not None)
    repeated = sum(1 for number in identities.values() if number > 1)
    if repeated:
        report(
            "XCOM_AUDIT_REPEATED_WRITE",
            Severity.WARNING,
            f"Keys that appear several times for the same task instance: {repeated}.",
            "Review duplicate pushes and retries.",
            keys=repeated,
        )
    suspicious = {
        item.key
        for item in items
        if (policy.detect_secrets and detector.is_sensitive_name(item.key))
        or find_credential(item.key)
    }
    if suspicious:
        report(
            "XCOM_AUDIT_POTENTIAL_SECRET",
            Severity.WARNING,
            f"Keys with a name that suggests a credential: {len(suspicious)}.",
            "Use an Airflow Connection or a secrets backend.",
            keys=len(suspicious),
        )
    unknown = sum(1 for item in items if item.size_bytes is None)
    if unknown:
        report(
            "XCOM_AUDIT_SIZE_UNKNOWN",
            Severity.INFO,
            f"Entries without a known size: {unknown}.",
            "Add size_bytes to the snapshot, see docs/auditing.md.",
            entries=unknown,
        )
    return result


def _build_opener() -> Any:
    """Return a client that checks certificates and does not follow redirects."""
    import ssl
    import urllib.request

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args: Any, **kwargs: Any) -> None:
            return  # the credentials must not be sent to another address

    context = ssl.create_default_context()
    return urllib.request.build_opener(NoRedirect, urllib.request.HTTPSHandler(context=context))


class XComAuditor:
    """List XCom metadata through the REST API of Airflow 2 (``/api/v1``) or 3 (``/api/v2``).

    Only ``GET`` requests to the version and the XCom list are sent, and only when ``scan`` is
    called. The list contains neither values nor sizes. Use ``token`` for a bearer token (Airflow
    3), or ``username`` and ``password`` for basic authentication (Airflow 2).
    """

    def __init__(
        self,
        base_url: str,
        token: str | None = None,
        *,
        username: str | None = None,
        password: str | None = None,
        timeout: float = 30.0,
        page_size: int = 100,
        max_entries: int = 10_000,
        policy: XComPolicy | None = None,
    ) -> None:
        parts = urlsplit(base_url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise XComConfigurationError("base_url must start with http:// or https://")
        if parts.username or parts.password or parts.query or parts.fragment:
            raise XComConfigurationError("base_url must not contain credentials or a query")
        if token and (username or password):
            raise XComConfigurationError("use either a token or a user name with a password")
        if not (1 <= page_size <= 1000 and max_entries >= 1 and timeout > 0):
            raise XComConfigurationError("page_size, max_entries or timeout is out of range")
        self.base_url = base_url.rstrip("/")
        self._headers = {"Accept": "application/json", "User-Agent": "wisen-airflowxcomguard"}
        if token:
            self._headers["Authorization"] = f"Bearer {token}"
        elif username is not None:
            import base64

            pair = f"{username}:{password or ''}".encode()
            self._headers["Authorization"] = "Basic " + base64.b64encode(pair).decode()
        if any(char in value for value in self._headers.values() for char in "\r\n"):
            raise XComConfigurationError("credentials must not contain line breaks")
        self._timeout = timeout
        self._page_size = page_size
        self._max_entries = max_entries
        self._policy = policy
        self._opener = _build_opener()

    def _get(self, path: str) -> Any:
        import urllib.error
        import urllib.request

        request = urllib.request.Request(self.base_url + path, headers=self._headers)  # noqa: S310
        try:
            with self._opener.open(request, timeout=self._timeout) as response:
                data = response.read(_MAX_RESPONSE_BYTES + 1)
        except urllib.error.HTTPError as error:
            error.close()
            if error.code in (401, 403):
                raise XComAuditConnectionError(
                    f"Airflow refused the credentials (HTTP {error.code})"
                ) from None
            if error.code == 404:
                return None
            raise XComAuditConnectionError(f"Airflow answered with HTTP {error.code}") from None
        except (OSError, ValueError) as error:
            reason = getattr(error, "reason", error)
            raise XComAuditConnectionError(
                f"Airflow cannot be reached ({type(reason).__name__})"
            ) from None
        if len(data) > _MAX_RESPONSE_BYTES:
            raise XComAuditError("the answer of Airflow is too large, use a smaller page_size")
        try:
            return json.loads(data)
        except (ValueError, RecursionError):
            raise XComAuditConnectionError(
                "the answer is not JSON; is base_url the address of Airflow?"
            ) from None

    def _api(self) -> str:
        for prefix in ("/api/v2", "/api/v1"):
            answer = self._get(f"{prefix}/version")
            if isinstance(answer, dict) and "version" in answer:
                return prefix
        raise XComAuditConnectionError("no Airflow REST API was found at base_url")

    def scan(
        self,
        dag_id: str,
        run_id: str,
        task_id: str | None = None,
        *,
        max_entries_per_task: int = 100,
    ) -> AuditReport:
        """Audit the XComs of a DAG run, or of one task in it."""
        prefix = self._api()
        path = (
            f"{prefix}/dags/{quote(dag_id, safe='')}/dagRuns/{quote(run_id, safe='')}"
            f"/taskInstances/{quote(task_id, safe='') if task_id else '~'}/xcomEntries"
        )
        entries: list[XComEntry] = []
        total = 0
        while len(entries) < self._max_entries:
            limit = min(self._page_size, self._max_entries - len(entries))
            page = self._get(f"{path}?{urlencode({'limit': limit, 'offset': len(entries)})}")
            if page is None:
                raise XComAuditError("Airflow does not know this DAG run or task")
            rows = page.get("xcom_entries") if isinstance(page, dict) else None
            if not isinstance(rows, list):
                raise XComAuditError("the answer of Airflow has an unexpected format")
            total = page.get("total_entries", 0)
            entries += [
                _entry(row, number, run_id) for number, row in enumerate(rows, len(entries))
            ]
            if not rows or len(entries) >= total:
                break
        complete = len(entries) >= total
        notes = ["Airflow's REST API does not provide the size of XCom entries."]
        if not entries:
            # Airflow answers with an empty list for a run that does not exist.
            notes.append("No XComs were found. Check the DAG, run and task ID.")
        if not complete:
            notes.append(f"Only {len(entries)} of {total} entries were read.")
        return audit_entries(
            entries,
            self._policy,
            source=self.base_url,
            max_entries_per_task=max_entries_per_task,
            complete=complete,
            notes=notes,
        )
