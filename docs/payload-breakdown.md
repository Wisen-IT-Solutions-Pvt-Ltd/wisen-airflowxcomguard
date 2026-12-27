# Payload breakdown

```python
report = XComGuard().inspect(payload)
print(report.breakdown())
```

```text
Field           Size  Share
---------------------------
$.records   57.5 KiB  91.3%
$.report     5.4 KiB   8.6%
$.metadata      19 B   0.0%
$.status         9 B   0.0%
```

| Call | Result |
|---|---|
| `breakdown(5)` | The five largest fields |
| `breakdown(nested=True)` | Also parts inside other parts |
| `breakdown(kind="string", nested=True)` | The largest texts at any depth |
| `top_contributors(...)` | The same as `PayloadContributor` objects |

Kinds are `object`, `array`, `string`, `binary` and `other`.

- Sizes are those of the serialized values. Field names, colons and commas are not included, so the
  sum is less than the total.
- Nested parts are also counted in the part that contains them.
- Only the 25 largest direct fields, and the 25 largest nested parts of each kind from 256 bytes on,
  are kept. Short texts inside small dictionaries are not listed separately.
- Binary objects show their size in memory, because they have no JSON form.
- After a truncated inspection, all sizes are lower bounds.
