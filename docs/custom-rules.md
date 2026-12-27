# Custom rules

A rule has a `rule_id` and a method `evaluate(context)` that returns a list of `Finding` objects:

```python
from wisen_airflowxcomguard import Finding, Recommendation, Severity, XComGuard


class NoLocalPaths:
    rule_id = "ACME_LOCAL_PATH"

    def evaluate(self, context):
        value = context.value
        if isinstance(value, dict) and str(value.get("uri", "")).startswith("file:"):
            advice = Recommendation("use_shared_storage", "Use a bucket that all workers can read.")
            return [Finding(self.rule_id, Severity.ERROR, "$.uri", "Local file.", advice)]
        return []


guard = XComGuard(rules=[NoLocalPaths()])
```

The context contains:

| Attribute | Content |
|---|---|
| `value` | The payload. Do not copy values into a finding, and do not change it |
| `payload_type`, `policy` | Type name and active policy |
| `serialization` | Size, measurement type, success |
| `metrics` | Number of values, depth, largest collection |
| `observations`, `of_kind(...)` | Facts from the traversal, with path and type |
| `totals` | How often each kind of observation occurred |
| `offloaded` | Whether the value goes to object storage |

The payload is traversed once for all rules. Prefer observations to a traversal of your own. Their
kinds include `large_collection`, `large_string`, `secret`, `dataframe` and `unsupported`.

## Filters

`enabled_rules`, `disabled_rules`, `severities` and `fail_rules` also accept the IDs of custom
rules. The prefix `XCOM_` is reserved for built-in rules, so that a misspelled ID is noticed.

## Errors

If a rule raises an exception, the report contains `XCOM_RULE_ERROR` with the type of the exception,
and all other rules still run. With `XComGuard(on_rule_error="raise")`, the exception is raised.
