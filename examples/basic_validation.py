"""Inspect a small payload."""

from wisen_airflowxcomguard import XComGuard

guard = XComGuard(max_bytes=48 * 1024)
report = guard.inspect({"customer_id": 123, "status": "processed"})

print(report.is_valid)
print(report.size_bytes)
print(report.to_text())
