"""Audit an inventory of stored XComs without access to Airflow."""

from pathlib import Path

from wisen_airflowxcomguard import audit_entries, parse_snapshot

file = Path(__file__).parent / "fixtures" / "xcom_metadata.json"
entries, _ = parse_snapshot(file.read_bytes())
print(audit_entries(entries, source=file.name).to_text())
