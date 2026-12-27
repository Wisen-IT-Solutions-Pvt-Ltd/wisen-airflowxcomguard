"""Check the input of ``expand()`` and project the volume of the mapped tasks."""

from wisen_airflowxcomguard import XComGuard

files = [f"s3://bucket/part-{number}.parquet" for number in range(5000)]
guard = XComGuard(max_bytes="256KiB")
print(guard.inspect_mapping(files, estimated_output_bytes_per_task=4096).to_text())

batches = [files[start : start + 100] for start in range(0, len(files), 100)]
report = guard.inspect_mapping(batches, estimated_output_bytes_per_task=4096)
print(f"\nIn batches of 100: {report.metrics.mapping_items} tasks, {report.status.value}")
