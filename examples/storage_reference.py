"""Describe data in external storage."""

from wisen_airflowxcomguard import XComReference, XComSensitiveDataError, redact_uri

reference = XComReference(
    uri="s3://data-bucket/orders.parquet",
    format="parquet",
    size_bytes=12_582_912,
    row_count=100_000,
)
print(reference.storage, reference.to_dict())

signed = "https://bucket.example/orders.parquet?X-Amz-Signature=example"
try:
    XComReference(uri=signed)
except XComSensitiveDataError as error:
    print(error)
print("For a log:", redact_uri(signed))
