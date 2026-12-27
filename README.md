# wisen-airflowxcomguard

Checks Apache Airflow XCom payloads **before** they are pushed: oversized results, values that
cannot be serialized, and credentials that should not be in the metadata database. It works as a
TaskFlow decorator, a push helper, a guard for a whole deployment, a command line tool and a linter
for DAG files.

```python
@task
@guard_xcom(max_bytes="48KiB", mode="strict")
def extract():
    return rows  # 314 KiB: the task fails with a clear message, and nothing is stored
```

- No dependencies on Python 3.11+ (only `tomli` on 3.10). Airflow, pandas and NumPy are optional.
- Calculates the exact size of the JSON that Airflow stores, without creating it in memory.
- Tested with Airflow 2.10.5, 2.11.2, 3.0.6 and 3.4.1, and with Python 3.10 to 3.14.
- No telemetry, no monkey-patching, no changes to stored XComs.

## Why oversized XComs matter

XCom is made for small pieces of metadata. By default, every value is a row in the metadata
database, which the scheduler, the API server and all workers share. A task that returns a
DataFrame or a complete API response works in a test and becomes a problem in production: the
database grows with every run, the UI slows down, and mapped tasks multiply the volume.

**Airflow has no universal size limit for XCom.** What is possible depends on the version, the
database, the XCom backend and your infrastructure. The limits in this package are a policy that you
choose. The default of 48 KiB is a recommendation, not an Airflow rule.

## Features

| Area | What it does |
|---|---|
| Size | Exact serialized size, warning and maximum thresholds, breakdown by field |
| Serialization | Functions, generators, open files, connections, bytes, cycles, bad keys, NaN, with the exact path |
| Structure | Long collections, long texts, Base64, deep nesting |
| Data | pandas DataFrames and NumPy arrays, without converting them |
| Security | Fields and texts that look like credentials; values never appear in a report |
| Airflow | `@guard_xcom`, `safe_xcom_push`, guarded XCom backend, dynamic task mapping, object storage |
| Development | DAG linter, `assert_xcom_safe` for tests, metrics callback, custom rules and serializers |
| Operations | Audit of stored XComs from a file or the REST API, `doctor` command |

## Installation

```bash
pip install wisen-airflowxcomguard
```

## Quick start

```python
from wisen_airflowxcomguard import XComGuard

guard = XComGuard(max_bytes="32KiB")
report = guard.inspect({"records": list(range(100_000)), "callback": print})

print(report.is_valid)  # False
print(report.size_bytes)  # 688917
print(report.to_text())  # findings with path and recommendation
print(report.breakdown())  # the largest fields
```

```text
[ERROR] XCOM_SERIALIZATION_FAILED
  Object path: $.callback
  Object type: builtin_function_or_method
  Finding: An object of type builtin_function_or_method is executable code and cannot be serialized.
  Recommendation: Return serializable data instead of executable or live Python objects.
```

## TaskFlow

Put `@guard_xcom` **below** `@task`:

```python
from airflow.sdk import task  # Airflow 2: from airflow.decorators import task
from wisen_airflowxcomguard import XComReference, guard_xcom


@task
@guard_xcom(max_bytes="48KiB", mode="strict")
def extract() -> dict:
    orders = load_orders()  # your code
    uri = write_to_storage(orders)  # your code
    return XComReference(uri, format="parquet", row_count=len(orders)).to_dict()
```

The return value, exceptions, the signature and `multiple_outputs` stay as they are, and
`async` functions work too. The decorator sees only the return value. For explicit pushes there is a
helper that validates first and then calls Airflow's `xcom_push`:

```python
from wisen_airflowxcomguard import safe_xcom_push

safe_xcom_push(task_instance=ti, key="summary", value=summary, max_bytes="48KiB", mode="strict")
```

### Every push in a deployment

A guarded XCom backend also covers operators and `ti.xcom_push`. You select it in the Airflow
configuration, the package never does that itself:

```python
# plugins/xcom_backend.py
from airflow.sdk.bases.xcom import BaseXCom  # Airflow 2: airflow.models.xcom
from wisen_airflowxcomguard import guard_xcom_backend

GuardedXCom = guard_xcom_backend(BaseXCom, max_bytes="256KiB", mode="warn")
```

```bash
export AIRFLOW__CORE__XCOM_BACKEND=xcom_backend.GuardedXCom
```

It can also wrap Airflow's object storage backend. Values that this backend moves to storage are
then not reported as a problem for the database. See
[Airflow integration](https://github.com/Wisen-IT-Solutions-Pvt-Ltd/wisen-airflowxcomguard/blob/main/docs/airflow-integration.md).

## Modes

| Mode | Violation |
|---|---|
| `observe` | Only in the report |
| `warn` (default) | Logged without values, the task continues |
| `strict` | `XComPolicyViolation`, nothing is pushed |

`inspect()` never raises for a violation. `validate()`, the decorator and the push helper apply the
mode. A payload that could not be inspected completely is never called valid, and strict mode rejects
it unless you set `fail_on_incomplete=False`.

## Policies

```python
from wisen_airflowxcomguard import Policies, XComGuard

policy = Policies.strict().with_overrides(max_bytes="128KiB", secret_allowlist=["page_token"])
guard = XComGuard(policy)
```

Presets are `default`, `strict`, `development`, `metadata_only` and `object_storage`. Without a
policy object, options come from arguments, then `XCOMGUARD_*` environment variables, then a TOML
file, then the defaults. All options are in [Policies](https://github.com/Wisen-IT-Solutions-Pvt-Ltd/wisen-airflowxcomguard/blob/main/docs/policies.md).

## Size and serialization

`measurement_type` tells how far a size can be trusted:

| Type | Meaning |
|---|---|
| `measured` | Exactly the bytes that the serializer produces |
| `estimated` | A part was not serialized for real |
| `bounded` | A lower bound, because something could not be counted |
| `unavailable` | Not known |

The `json` strategy is standard JSON. The `airflow` strategy follows Airflow's own rules, which also
accept tuples, sets, dates, `Decimal`, dataclasses and NumPy numbers. It is used automatically where
Airflow is installed. What Airflow really supports is sometimes surprising: in all tested versions,
`bytes`, enums and NumPy arrays fail, and UUIDs work in 3.4.1 but not in 3.0.6. See
[Serialization](https://github.com/Wisen-IT-Solutions-Pvt-Ltd/wisen-airflowxcomguard/blob/main/docs/serialization.md).

JSON size is not always what a backend stores: PostgreSQL converts JSON to a binary format, and other
backends may compress it.

## Credentials

Field names such as `password`, `apiKey` or `client_secret` are reported by default.
`detect_secret_values=True` also searches texts for well-known formats. This is a heuristic with
false positives and misses, not a data-loss prevention system. Reports, logs and exceptions contain
paths, types and sizes, never values.

## Dynamic task mapping

```python
report = guard.inspect_mapping(files, estimated_output_bytes_per_task=4096)
```

This checks the number of items against a limit (1024, like Airflow's default `max_map_length`) and
projects the volume of all mapped tasks. The projection is an assumption, not a measurement of
stored data.

## Command line

```bash
xcomguard inspect payload.json --breakdown
xcomguard validate payload.json --max-bytes 48KiB      # exit code 1 for a violation
cat payload.json | xcomguard inspect - --format json
xcomguard lint dags/                                   # find risky returns without running a DAG
xcomguard audit --snapshot xcom_metadata.json
xcomguard doctor                                       # versions, XCom backend, active policy
```

```text
dags/orders.py:11: WARNING XCOM_DATAFRAME_DETECTED The result of read_csv() seems to be a table. ...
dags/orders.py:21: ERROR XCOM_GENERATOR_DETECTED A generator cannot be serialized. ...
```

The linter only parses files, so it fits into pre-commit and CI. All commands, options and exit codes
are in the [CLI reference](https://github.com/Wisen-IT-Solutions-Pvt-Ltd/wisen-airflowxcomguard/blob/main/docs/cli-reference.md).

## In your DAG tests

```python
from wisen_airflowxcomguard import assert_xcom_safe


def test_summary_is_small():
    assert_xcom_safe(summarize(sample_orders), max_bytes="4KiB", serializer="airflow")
```

## Custom rules and metrics

```python
from wisen_airflowxcomguard import Finding, Recommendation, Severity, XComGuard


class SourceRequired:
    rule_id = "ACME_SOURCE_REQUIRED"

    def evaluate(self, context):
        if isinstance(context.value, dict) and "source" not in context.value:
            advice = Recommendation("add_source", "Add the name of the source system.")
            return [Finding(self.rule_id, Severity.ERROR, "$", "No source.", advice)]
        return []


guard = XComGuard(rules=[SourceRequired()])
```

`@guard_xcom(on_report=...)` hands every report to your function, for example to send
`report.size_bytes` to StatsD. See [Custom rules](https://github.com/Wisen-IT-Solutions-Pvt-Ltd/wisen-airflowxcomguard/blob/main/docs/custom-rules.md).

## Auditing stored XComs

`xcomguard audit` reads an inventory file, or lists the entries of a DAG run through Airflow's REST
API. It only reads metadata and never requests values. **Airflow's API does not provide sizes**, so
these come only from an inventory file. [Auditing](https://github.com/Wisen-IT-Solutions-Pvt-Ltd/wisen-airflowxcomguard/blob/main/docs/auditing.md) shows SQL that creates one.

## Compatibility

| Airflow | Python | Tested |
|---|---|---|
| 2.10.5, 2.11.2 | 3.12 | Calculated sizes against `BaseXCom`, decorator, push helper and guarded backend in DAG runs, object storage threshold, REST audit |
| 3.0.6, 3.4.1 | 3.12 | The same |
| Not installed | 3.10, 3.11, 3.12, 3.13, 3.14 | Everything except the integration |

Other versions from 2.10 on probably work, but have not been tested. The runs used Airflow's
`dag.test()` with SQLite.

## Performance

Python 3.13 on Windows, `python benchmarks/benchmark.py`:

| Payload | Inspection | Extra memory | `json.dumps` for comparison |
|---|---:|---:|---:|
| 1 KiB of records | 0.18 ms | 4 KiB | 0.01 ms |
| 10 KiB of records | 0.77 ms | 7 KiB | 0.10 ms |
| 100 KiB of records | 7.1 ms | 9 KiB | 1.1 ms |
| 1 MiB of records | 70 ms | 11 KiB | 12 ms, 1.1 MiB |
| 10 MiB of records | 726 ms | 11 KiB | 117 ms, 12.3 MiB |
| 1,000,000 numbers | 100 ms | 21 KiB | 74 ms, 7.9 MiB |

An inspection takes longer than `json.dumps` because it looks at every value, but its memory does not
grow with the payload. The import takes about 0.1 s. More in
[Performance](https://github.com/Wisen-IT-Solutions-Pvt-Ltd/wisen-airflowxcomguard/blob/main/docs/performance.md).

## Security

The inspection does not call methods of unknown objects, consume iterators, read files or unpickle
anything. Depth, number of values and bytes are limited. Two options run code that you choose:
`run_custom_serializers=True` and your own rules or serializers. See
[Security](https://github.com/Wisen-IT-Solutions-Pvt-Ltd/wisen-airflowxcomguard/blob/main/docs/security.md).

## Known limitations

- The decorator does not see values that a function pushes itself.
- The size of DataFrames, Pydantic models and objects with their own `serialize` method is unknown
  unless you allow their code to run.
- With `enable_xcom_pickling` in Airflow 2, the calculated sizes do not apply.
- The linter recognizes common patterns by name and can be wrong.

The full list is in [Limitations](https://github.com/Wisen-IT-Solutions-Pvt-Ltd/wisen-airflowxcomguard/blob/main/docs/limitations.md).

## Contributing

Bug reports with a small payload are especially helpful. See
[CONTRIBUTING.md](https://github.com/Wisen-IT-Solutions-Pvt-Ltd/wisen-airflowxcomguard/blob/main/CONTRIBUTING.md), and [SECURITY.md](https://github.com/Wisen-IT-Solutions-Pvt-Ltd/wisen-airflowxcomguard/blob/main/SECURITY.md) for vulnerabilities.

## Who uses it

Wisen IT Solutions maintains this package alongside our
<a href="https://pythontrainingcourses.com/data-engineering/airflow-training/" title="Python Airflow Course">Python Airflow Course</a>
and
<a href="https://pythontrainingcourses.com/data-engineering-training/" title="Data Engineering Course">Data Engineering Course</a>,
where returning a whole DataFrame from a task is one of the most common first mistakes. The
[examples](https://github.com/Wisen-IT-Solutions-Pvt-Ltd/wisen-airflowxcomguard/tree/main/examples) show such mistakes next to a better version.

## Support

For bug reports or feature requests, open an issue on [GitHub](https://github.com/Wisen-IT-Solutions-Pvt-Ltd/wisen-airflowxcomguard/issues).
For other questions, email [info@wisenitsolutions.com](mailto:info@wisenitsolutions.com).

## Authors and license

Kannan Wisen (Kannan Subash) and Gym Prathap,
<a href="https://pythontrainingcourses.com" title="Python training courses by Wisen IT Solutions">Wisen IT Solutions</a>, Chennai, India.
Home page: [pythontrainingcourses.com](https://pythontrainingcourses.com)

Released under the MIT License. See the `LICENSE` file. Apache Airflow is a trademark of the Apache
Software Foundation. This project is not affiliated with or endorsed by it.
