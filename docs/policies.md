# Policies

```python
from wisen_airflowxcomguard import Policies, XComGuard, XComPolicy

guard = XComGuard(XComPolicy(max_bytes="64KiB", mode="strict"))
guard = XComGuard(Policies.strict().with_overrides(max_bytes="128KiB"))
guard = XComGuard(max_bytes="64KiB", mode="strict")
```

All thresholds are recommendations of this package. Airflow has no universal XCom size limit.

## Options

| Option | Default | Meaning |
|---|---|---|
| `max_bytes` | 48 KiB | Larger payloads violate the policy |
| `warning_bytes` | half of `max_bytes` | Larger payloads cause a warning |
| `max_depth` | 20 | Nesting of containers. Deeper values are not inspected |
| `max_collection_items` | 10,000 | Items in a list, tuple or set |
| `max_dict_keys` | same | Separate limit for dictionaries |
| `max_string_bytes` | 16 KiB | A single text |
| `max_binary_bytes` | 16 KiB | A single binary object |
| `max_nodes` | 1,000,000 | The inspection stops after this many values |
| `max_inspection_bytes` | 32 MiB | The inspection stops once the payload is larger |
| `max_mapping_items` | 1024 | For `inspect_mapping` |
| `max_aggregate_bytes` | 10 MiB | Projected volume of all mapped tasks |
| `offload_threshold_bytes` | none | See [Object storage](object-storage.md) |
| `max_offloaded_bytes` | none | Limit for values in object storage |
| `detect_secrets` | on | Suspicious field names |
| `detect_secret_values` | off | Well-known credential formats in texts |
| `secret_key_patterns`, `secret_value_patterns` | none | Your own regular expressions |
| `secret_allowlist` | none | Names (`page_token`) or paths (`$.rows[*].token`) |
| `detect_dataframes`, `detect_numpy_arrays` | on | The hint, not the check for serialization |
| `mode` | `warn` | `observe`, `warn`, `strict` |
| `fail_on` | `error` | Severity from which a finding is blocking |
| `fail_rules` | none | Rules that are always blocking |
| `fail_on_incomplete` | on | Strict mode rejects incomplete inspections |
| `enabled_rules`, `disabled_rules` | all, none | Rule IDs |
| `severities` | none | Severity per rule ID |

Sizes accept bytes or `B`, `KB`, `MB`, `GB` (powers of 1000), `KiB`, `MiB`, `GiB` (powers of 1024).

A disabled rule no longer has any effect. If you disable `XCOM_SERIALIZATION_FAILED`, for example, a
function in the payload does not make it invalid, although Airflow will still fail.

## Presets

| Preset | Maximum | Mode | Purpose |
|---|---|---|---|
| `Policies.default()` | 48 KiB | warn | General-purpose validation |
| `Policies.strict()` | 32 KiB | strict | Conservative limits, credentials are blocking |
| `Policies.development()` | 48 KiB | warn | Warns from 8 KiB on |
| `Policies.metadata_only()` | 4 KiB | strict | Only small identifiers and references |
| `Policies.object_storage()` | 1 MiB | warn | Backend that offloads from 1 MiB on |

## Configuration

Explicit arguments win over environment variables, these over the TOML file, and this over the
defaults. A preset that is named in one source replaces everything from weaker sources. A policy
object is complete: nothing else is read.

```toml
# xcomguard.toml
[guard]
mode = "warn"
warning_bytes = "24KiB"
max_bytes = "48KiB"
detect_secrets = true

[rules]
disabled = ["XCOM_NUMPY_ARRAY_DETECTED"]

[rules.severities]
XCOM_LARGE_COLLECTION = "error"
```

In Python, the file is read if `XCOMGUARD_CONFIG` names it or with `XComGuard(config="...")`. The
command line also reads `xcomguard.toml` in the current folder.

| Variable | Option |
|---|---|
| `XCOMGUARD_MODE` | `mode` |
| `XCOMGUARD_MAX_BYTES`, `XCOMGUARD_WARNING_BYTES` | `max_bytes`, `warning_bytes` |
| `XCOMGUARD_MAX_DEPTH`, `XCOMGUARD_MAX_ITEMS` | `max_depth`, `max_collection_items` |
| `XCOMGUARD_DETECT_SECRETS` | `detect_secrets` |
| `XCOMGUARD_POLICY` | Preset |
| `XCOMGUARD_SERIALIZER` | `auto`, `json` or `airflow` |
| `XCOMGUARD_CONFIG` | Path of the TOML file |

Unknown settings and invalid values are errors.
