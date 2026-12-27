"""Find values that cannot be serialized, with their exact position."""

from datetime import datetime, timezone

from wisen_airflowxcomguard import XComGuard

payload = {
    "customers": [
        {"name": "Anna", "metadata": {"callback": lambda x: x + 1}},
        {"name": "Ravi", "photo": b"\x89PNG"},
    ],
    "created": datetime(2026, 1, 1, tzinfo=timezone.utc),
}

# Plain JSON has no dates. Airflow's own rules do, so only two problems remain there.
for serializer in ("json", "airflow"):
    report = XComGuard(serializer=serializer).inspect(payload)
    print(f"{serializer}:")
    for finding in report.findings:
        print(f"  {finding.path}: {finding.rule_id} ({finding.object_type})")
