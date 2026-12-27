# TaskFlow integration

```python
@task
@guard_xcom(max_bytes="64KiB", mode="strict")
def process_orders():
    return {"order_count": 100, "output_uri": "s3://example/orders.parquet"}
```

`@guard_xcom` must be **below** `@task`. In the other order, it has no access to the return value and
raises an `XComConfigurationError` when the DAG is parsed.

- Options are those of `XComGuard`, for example `policy`, `serializer`, `rules` or `max_bytes`.
  `guard=` takes an existing guard.
- Without options, `@guard_xcom` warns and never blocks.
- The function's name, docstring, signature and annotations are kept, so `expand()` works.
- `async` functions are awaited. Check that your Airflow version supports them as tasks.
- An exception of the function is passed on unchanged.

## Multiple outputs

With `multiple_outputs`, Airflow stores every value of the dictionary as its own XCom **and** the
complete dictionary as `return_value`. This was the case in all tested versions. Airflow also enables
it if the return annotation is a dictionary. The guard follows the same rule, and
`multiple_outputs=True` or `False` overrides it.

The report then contains `metrics.aggregate_bytes`, and `XCOM_AGGREGATE_SIZE_WARNING` appears if all
entries together are over `max_bytes`. If you do not need the separate values, use
`@task(multiple_outputs=False)`.

## What the decorator does not see

- Values that the function pushes with `ti.xcom_push`. Use `safe_xcom_push`.
- Results of classic operators. Use [`guard_xcom_backend`](airflow-integration.md).

## Mapped tasks

The guard checks each mapped instance. For the input and the total volume, use `inspect_mapping`:

```python
report = XComGuard().inspect_mapping(files, estimated_output_bytes_per_task=4096)
```

The default limit of 1024 items equals Airflow's default for `max_map_length`. The projected volume
assumes that every instance stores one XCom of the estimated size.
