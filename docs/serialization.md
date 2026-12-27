# Serialization

## Strategies

| Strategy | Rules |
|---|---|
| `json` | Standard JSON, the same bytes as `json.dumps(value)`. NaN is an error |
| `airflow` | Airflow's default XCom serialization, for version 2 or 3 |
| `auto` | `airflow` where Airflow is installed, otherwise `json` |

For payloads of dictionaries, lists, texts and numbers, both give the same size. To check code for
Airflow on a computer without it, choose `serializer="airflow"`: plain JSON would reject dates and
sets, which Airflow accepts.

The size is calculated while the payload is traversed. The JSON text is never created as a whole.

## What Airflow supports

These are results of tests with the default backend:

| Type | 2.10.5, 2.11.2 | 3.0.6 | 3.4.1 |
|---|---|---|---|
| `datetime`, `date`, `timedelta`, `Decimal` | yes | yes | yes |
| `set`, `frozenset`, dataclass, attrs object | yes | yes | yes |
| Nested tuple | becomes a list | yes | yes |
| `UUID` | no | no | yes |
| NumPy numbers | yes | yes | yes |
| NumPy arrays | no | no | no |
| `bytes`, `time`, `Enum`, `complex`, `deque`, `range` | no | no | no |
| `str` and `int` enums | value only | value only | value only |
| Tuple or date as a dictionary key | no | becomes text | becomes text |
| Dictionary with `__classname__` | no | no | no |

Such values are stored in an envelope with the class name, so a date takes 78 bytes.

## Exact or estimated

Where Airflow is installed, single values such as dates are given to its own serializer, and the size
is exact. Without Airflow, the size of these values is an estimate, and `measurement_type` says so.

DataFrames, Pydantic models and objects with a `serialize` method are not serialized. Their
serializers run application code or convert a whole data set. The report contains
`XCOM_SIZE_UNKNOWN` and is incomplete. To measure them as well:

```python
from wisen_airflowxcomguard import AirflowSerializer, XComGuard

guard = XComGuard(serializer=AirflowSerializer(run_custom_serializers=True))
```

This **executes code of the objects** and creates their complete serialized form in memory. Use it
only for payloads of your own tasks.

`AirflowSerializer(major_version=2)` applies the rules of the other version.

## Your own strategy

For a backend with another format, implement `name` and `inspect`:

```python
class MySerializer:
    name = "my-format"

    def inspect(self, value, *, max_bytes):
        size = len(my_format.dumps(value))
        return SerializationResult(self.name, True, size, MeasurementType.MEASURED)
```

Return `success=None` and `truncated=True` if you stop at `max_bytes`. An exception counts as a
serialization failure, and only its type is reported. The rules for size, structure and credentials
apply as usual. A complete example is
[custom_serializer.py](https://github.com/Wisen-IT-Solutions-Pvt-Ltd/wisen-airflowxcomguard/blob/main/examples/custom_serializer.py).

## JSON size and stored size

- PostgreSQL stores XComs of Airflow 3 as `JSONB`, a binary format with a different size.
- Backends may compress values or move them to object storage.
- Airflow 2 with `enable_xcom_pickling` stores pickled values. `xcomguard doctor` warns about it.
- The in-memory size of Python objects is something else again, and is never reported as payload size.
