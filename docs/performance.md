# Performance

Results of `python benchmarks/benchmark.py` with Python 3.13.5 on Windows (one machine, shortest of
several runs):

| Payload | Size | Inspection | Extra memory | json.dumps | Its memory |
|---|---:|---:|---:|---:|---:|
| 1 KiB of records | 1020 B | 0.18 ms | 4 KiB | 0.01 ms | 1.8 KiB |
| 10 KiB of records | 10 KiB | 0.77 ms | 6.6 KiB | 0.10 ms | 13.5 KiB |
| 100 KiB of records | 99.9 KiB | 7.05 ms | 9.4 KiB | 1.06 ms | 146.8 KiB |
| 1 MiB of records | 1 MiB | 69.54 ms | 10.7 KiB | 11.72 ms | 1.1 MiB |
| 10 MiB of records | 10 MiB | 726.26 ms | 10.7 KiB | 117.26 ms | 12.3 MiB |
| list of 1,000,000 numbers | 7.5 MiB | 99.66 ms | 21.2 KiB | 74.29 ms | 7.9 MiB |
| text of 10 MiB | 10 MiB | 20.56 ms | 193.1 KiB | 20.45 ms | 10 MiB |
| 800 nested dictionaries | 14.1 KiB | 6.81 ms | 232.9 KiB | 0.27 ms | 82 KiB |
| circular structure | 10 KiB | 0.68 ms | 3.8 KiB | fails | - |
| bytes of 10 MiB | unknown | 0.07 ms | 3 KiB | fails | - |
| NumPy array of 80 MB | unknown | 0.09 ms | 3.4 KiB | fails | - |
| DataFrame, 1,000,000 x 4 | unknown | 0.56 ms | 12.2 KiB | fails | - |

Import: 105 ms.

- The time grows in proportion to the number of values.
- An inspection is several times slower than `json.dumps` for records, because it looks at every
  value and field name in Python. For payloads within a sensible policy this is a few milliseconds.
- The extra memory depends on the nesting, not on the size.
- Numbers and short texts in long lists, and small dictionaries of simple values, are measured in
  blocks. `detect_secret_values` and secret value patterns turn this off for texts.

## Large payloads

An inspection normally continues after `max_bytes`, to report the real size and the largest fields.
If tasks may return very large results by mistake, stop earlier:

```python
XComGuard(max_bytes="48KiB", max_inspection_bytes="1MiB")
```

For 10 MiB of records, this took 54 ms instead of 726 ms. The size is then a lower bound.
