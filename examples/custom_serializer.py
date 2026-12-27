"""Measure what a backend of your own stores, here compressed JSON."""

import json
import zlib

from wisen_airflowxcomguard import MeasurementType, SerializationResult, XComGuard


class CompressedJson:
    name = "json+zlib"

    def inspect(self, value: object, *, max_bytes: int) -> SerializationResult:
        compressor = zlib.compressobj()
        size = 0
        # iterencode() produces the text in pieces, so it is never in memory as a whole.
        for part in json.JSONEncoder().iterencode(value):
            size += len(compressor.compress(part.encode()))
            if size > max_bytes:
                return SerializationResult(
                    self.name, None, size, MeasurementType.BOUNDED, truncated=True
                )
        size += len(compressor.flush())
        return SerializationResult(self.name, True, size, MeasurementType.MEASURED)


payload = {"rows": [{"status": "processed", "region": "south"}] * 5000}
for guard in (XComGuard(serializer="json"), XComGuard(serializer=CompressedJson())):
    report = guard.inspect(payload)
    print(f"{report.serialization.strategy}: {report.size_bytes} bytes, {report.status.value}")
