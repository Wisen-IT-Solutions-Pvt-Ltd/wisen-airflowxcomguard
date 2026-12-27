# Object storage

## References

Store large data outside XCom and return where it is:

```python
from wisen_airflowxcomguard import XComReference

reference = XComReference(
    uri="s3://my_connection@data-bucket/orders.parquet",
    format="parquet",
    size_bytes=12_582_912,
    row_count=100_000,
    checksum="sha256:...",
    metadata={"partition": "2026-12-01"},
)
return_value = reference.to_dict()
```

`XComReference.from_dict()` reads it in the next task. Any URI, path or identifier is accepted.
Nothing is uploaded, downloaded or checked for existence.

A URI with a password or a signature raises `XComSensitiveDataError`, because the reference would
store it in the database. It is not masked silently, since a masked address would not work.
`redact_uri()` masks an address for a log.

## Airflow's object storage backend

`XComObjectStorageBackend` of the `common.io` provider moves values from a threshold on to object
storage and keeps a reference in the database. A large payload is then intended. Tell the guard:

```python
from wisen_airflowxcomguard import Policies, XComGuard, detect_backend

guard = XComGuard(Policies.object_storage(threshold="1MiB", max_offloaded_bytes="100MiB"))

policy = detect_backend().apply_to(Policies.default())  # reads the Airflow configuration
```

| Serialized size | Check |
|---|---|
| Below the threshold | `max_bytes`, because the value is stored in the database |
| From the threshold on | `max_offloaded_bytes`, if set |

If the threshold is negative or not configured, the backend keeps everything in the database, and
`detect_backend` reports `offloads=False`. For a backend that is not known, `offloads` is `None` and
nothing is assumed.

`guard_xcom_backend(XComObjectStorageBackend, ...)` reads the threshold automatically. Tests with
Airflow 2.10.5, 2.11.2, 3.0.6 and 3.4.1 confirm that it predicts to the byte which values are moved.

## The different sizes

| Size | In the report |
|---|---|
| Python objects in memory | Not reported, except as a detail for DataFrames, arrays and binary objects |
| Serialized payload | `size_bytes` |
| Object in storage | The same, unless the backend compresses it |
| Row in the database | The serialized payload, or a short reference if `offloaded` is true |
