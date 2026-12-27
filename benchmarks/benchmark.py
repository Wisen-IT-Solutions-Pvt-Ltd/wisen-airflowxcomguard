"""Measure inspection time, extra memory and import time. Usage: python benchmarks/benchmark.py"""

from __future__ import annotations

import json
import platform
import subprocess
import sys
import time
import tracemalloc
from collections.abc import Callable
from typing import Any

from wisen_airflowxcomguard import XComGuard, format_size

KIB = 1024


def records(size: int) -> list[dict[str, Any]]:
    """Return rows as they come from an API, with about ``size`` bytes of JSON."""
    row = {"id": 12345, "name": "customer name", "active": True, "score": 0.75, "city": None}
    return [dict(row) for _ in range(max(size // (len(json.dumps(row)) + 2), 1))]


def nested(depth: int) -> dict[str, Any]:
    value: dict[str, Any] = {"end": 1}
    for _ in range(depth):
        value = {"next": value, "n": 1}
    return value


def circular() -> dict[str, Any]:
    value: dict[str, Any] = {"rows": records(10 * KIB)}
    value["self"] = value
    return value


def best(function: Callable[[], object], seconds: float = 0.5) -> float:
    """Return the shortest of several runs in milliseconds."""
    times: list[float] = []
    end = time.perf_counter() + seconds
    while len(times) < 3 or time.perf_counter() < end:
        start = time.perf_counter()
        function()
        times.append(time.perf_counter() - start)
    return min(times) * 1000


def peak(function: Callable[[], object]) -> int:
    tracemalloc.start()
    function()
    result = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    return result


def import_time() -> float:
    def run(code: str) -> float:
        start = time.perf_counter()
        subprocess.run([sys.executable, "-c", code], check=True)
        return time.perf_counter() - start

    code = "import wisen_airflowxcomguard"
    return (min(run(code) for _ in range(5)) - min(run("pass") for _ in range(5))) * 1000


def main() -> None:
    cases: list[tuple[str, Any]] = [
        ("1 KiB of records", records(KIB)),
        ("10 KiB of records", records(10 * KIB)),
        ("100 KiB of records", records(100 * KIB)),
        ("1 MiB of records", records(KIB**2)),
        ("10 MiB of records", records(10 * KIB**2)),
        ("list of 1,000,000 numbers", list(range(1_000_000))),
        ("text of 10 MiB", "x" * (10 * KIB**2)),
        ("800 nested dictionaries", nested(800)),
        ("circular structure", circular()),
        ("bytes of 10 MiB", b"x" * (10 * KIB**2)),
    ]
    try:
        import numpy as np
        import pandas as pd
    except ImportError:
        pass
    else:
        cases.append(("NumPy array of 80 MB", np.zeros(10_000_000)))
        cases.append(("DataFrame, 1,000,000 x 4", pd.DataFrame(np.zeros((1_000_000, 4)))))

    guard = XComGuard(
        serializer="json", max_depth=900, max_nodes=5_000_000, max_inspection_bytes="64MiB"
    )
    print(f"Python {platform.python_version()}, {platform.system()} {platform.machine()}")
    print(f"Import: {import_time():.0f} ms\n")
    print("| Payload | Size | Inspection | Extra memory | json.dumps | Its memory |")
    print("|---|---:|---:|---:|---:|---:|")
    for name, value in cases:
        report = guard.inspect(value)
        row = [name, format_size(report.size_bytes)]
        row.append(f"{best(lambda value=value: guard.inspect(value)):.2f} ms")
        row.append(format_size(peak(lambda value=value: guard.inspect(value))))
        try:
            json.dumps(value)
        except (TypeError, ValueError):
            row += ["fails", "-"]
        else:
            row.append(f"{best(lambda value=value: json.dumps(value)):.2f} ms")
            row.append(format_size(peak(lambda value=value: json.dumps(value))))
        print(f"| {' | '.join(row)} |", flush=True)

    limited = XComGuard(serializer="json", max_inspection_bytes="1MiB")
    value = records(10 * KIB**2)
    elapsed = best(lambda: limited.inspect(value))
    print(f"\n10 MiB of records with max_inspection_bytes=1MiB: {elapsed:.2f} ms")


if __name__ == "__main__":
    main()
