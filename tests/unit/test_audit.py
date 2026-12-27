"""Snapshot audit and the REST client against a local stand-in server."""

import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

import pytest

from wisen_airflowxcomguard import (
    XComAuditConnectionError,
    XComAuditError,
    XComAuditor,
    XComConfigurationError,
    XComPolicy,
    audit_entries,
    parse_snapshot,
)


def entry(task="extract", key="return_value", **values):
    return {"dag_id": "sales", "run_id": "r1", "task_id": task, "key": key, **values}


def audit(rows, **options):
    entries, _ = parse_snapshot(json.dumps(rows).encode())
    return audit_entries(entries, **options)


def test_snapshot_audit():
    rows = [
        entry(size_bytes=100_000, timestamp="2026-12-01T10:00:00Z"),
        entry("load", size_bytes=10, timestamp="2026-12-01T10:00:00"),
        entry("load", "api_key", size_bytes=10),
        *[entry("mapped", map_index=i) for i in range(150)],
        entry("retry", timestamp="2026-12-01T10:00:00Z"),
        entry("retry", timestamp="2026-12-01T12:00:00+02:00"),
    ]
    report = audit(rows)
    found = [(x.task_id, x.rule_id.removeprefix("XCOM_AUDIT_")) for x in report.findings]
    assert found == [
        ("extract", "LARGE_ENTRY"),
        ("load", "POTENTIAL_SECRET"),
        ("mapped", "MANY_ENTRIES"),
        ("retry", "REPEATED_WRITE"),
        ("mapped", "SIZE_UNKNOWN"),
        ("retry", "SIZE_UNKNOWN"),
    ]
    assert (report.total_entries, report.known_bytes) == (155, 100_020)
    assert report.tasks[0].task_id == "extract"
    assert next(x for x in report.tasks if x.task_id == "mapped").mapped_instances == 150
    assert json.loads(report.to_json())["entries_without_size"] == 152
    assert "entries without a known size: 152" in report.to_text()
    assert "| ERROR |" in report.to_markdown()
    assert audit(rows, policy=XComPolicy(max_bytes="1MiB")).findings[0].rule_id != (
        "XCOM_AUDIT_LARGE_ENTRY"
    )
    assert "None." in audit([entry(size_bytes=1)]).to_text()
    assert "Recorded size: unknown" in audit([entry()]).to_text()
    with pytest.raises(XComConfigurationError):
        audit([], max_entries_per_task=0)


def test_repeated_writes_need_a_run():
    rows = [{**entry(), "run_id": None}] * 3
    assert "REPEATED" not in audit(rows).to_text()


def test_values_in_a_snapshot_are_dropped():
    entries, values = parse_snapshot(
        json.dumps({"xcom_entries": [entry(value="hunter2")], "total_entries": 1}).encode()
    )
    assert values == 1
    assert "hunter2" not in repr(entries)


@pytest.mark.parametrize(
    "data",
    [
        "x",
        "{}",
        "5",
        "[" * 100_000,
        "[5]",
        '[{"dag_id": "a"}]',
        json.dumps([entry(size_bytes=-1)]),
        json.dumps([entry(size_bytes="5")]),
        json.dumps([entry(timestamp="yesterday")]),
        json.dumps([{**entry(), "run_id": 5}]),
    ],
)
def test_invalid_snapshot(data):
    with pytest.raises(XComAuditError):
        parse_snapshot(data.encode())


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        url = urlsplit(self.path)
        self.server.requests.append((self.path, self.headers.get("Authorization")))
        status, body = self.server.answer(url.path, parse_qs(url.query))
        self.send_response(status)
        if status == 302:
            self.send_header("Location", "/elsewhere")
        self.end_headers()
        self.wfile.write(body if isinstance(body, bytes) else json.dumps(body).encode())

    def log_message(self, *args):
        pass


@pytest.fixture
def server():
    instance = HTTPServer(("127.0.0.1", 0), Handler)
    instance.requests = []
    thread = threading.Thread(target=instance.serve_forever, args=(0.01,), daemon=True)
    thread.start()
    instance.url = f"http://127.0.0.1:{instance.server_port}"
    yield instance
    instance.shutdown()
    instance.server_close()


def serve(prefix, rows):
    def answer(path, query):
        if path == f"{prefix}/version":
            return 200, {"version": "x"}
        if path.startswith(f"{prefix}/dags/sales/dagRuns/run%201/taskInstances/"):
            start, limit = int(query["offset"][0]), int(query["limit"][0])
            page = rows[start : start + limit]
            return 200, {"xcom_entries": page, "total_entries": len(rows)}
        return 404, {}

    return answer


@pytest.mark.parametrize("prefix", ["/api/v1", "/api/v2"])
def test_scan_reads_all_pages(server, prefix):
    rows = [{"dag_id": "sales", "task_id": "t", "key": f"k{i}"} for i in range(25)]
    server.answer = serve(prefix, rows)
    report = XComAuditor(server.url, "secret-token", page_size=10).scan("sales", "run 1")
    assert (report.total_entries, report.complete) == (25, True)
    assert report.tasks[0].runs == 1
    assert "does not provide the size" in report.to_text()
    assert all(auth == "Bearer secret-token" for _, auth in server.requests)
    assert "/taskInstances/~/xcomEntries" in server.requests[-1][0]
    report = XComAuditor(server.url, max_entries=5).scan("sales", "run 1", "t")
    assert (report.total_entries, report.complete) == (5, False)
    assert "Only 5 of 25" in report.to_text()


def test_scan_errors(server):
    auditor = XComAuditor(server.url, username="u", password="hunter2")
    for status, body, kind in [
        (401, {}, XComAuditConnectionError),
        (500, {}, XComAuditConnectionError),
        (302, {}, XComAuditConnectionError),
        (404, {}, XComAuditConnectionError),
        (200, b"<html>", XComAuditConnectionError),
    ]:
        server.requests.clear()
        server.answer = lambda path, query, answer=(status, body): answer
        with pytest.raises(kind) as caught:
            auditor.scan("sales", "run 1")
        assert "hunter2" not in str(caught.value)
        assert not any("elsewhere" in path for path, _ in server.requests)
    server.answer = serve("/api/v2", [])
    assert "No XComs were found" in auditor.scan("sales", "run 1").to_text()
    with pytest.raises(XComAuditError, match="does not know"):
        auditor.scan("other", "run 1")
    server.answer = lambda path, query: (200, {"version": "3", "xcom_entries": 5})
    with pytest.raises(XComAuditError, match="unexpected format"):
        auditor.scan("sales", "run 1")


def test_unreachable_and_arguments():
    with pytest.raises(XComAuditConnectionError, match="cannot be reached"):
        XComAuditor("http://127.0.0.1:9", timeout=2).scan("a", "b")
    for options in (
        {"base_url": "ftp://x"},
        {"base_url": "http://u:p@x"},
        {"base_url": "http://x", "token": "a", "username": "b"},
        {"base_url": "http://x", "token": "a\r\nHost: y"},
        {"base_url": "http://x", "page_size": 0},
    ):
        with pytest.raises(XComConfigurationError):
            XComAuditor(**options)
