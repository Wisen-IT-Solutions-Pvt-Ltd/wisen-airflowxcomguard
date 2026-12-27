"""Passing data through XCom, and passing a reference instead."""

import json
import tempfile
from pathlib import Path

from wisen_airflowxcomguard import XComGuard, XComPayloadTooLargeError, XComReference

guard = XComGuard(max_bytes="32KiB", mode="strict")
records = [{"id": number, "amount": number * 1.5} for number in range(10_000)]

# Incorrect: the whole result goes into the metadata database.
try:
    guard.validate({"records": records})
except XComPayloadTooLargeError as error:
    print(error.report.to_text())

# Improved: write the data to storage and return where it is.
with tempfile.TemporaryDirectory() as folder:
    file = Path(folder, "orders.json")
    file.write_text(json.dumps(records), encoding="utf-8")
    reference = XComReference(
        uri=file.as_uri(),
        format="json",
        size_bytes=file.stat().st_size,
        row_count=len(records),
    )
    report = guard.validate(reference.to_dict())
print()
print(f"With a reference: {report.status.value}, {report.size_bytes} bytes")
