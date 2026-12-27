"""Show which fields make a payload large."""

from wisen_airflowxcomguard import XComGuard

report = XComGuard().inspect(
    {
        "metadata": {"source": "sales"},
        "records": list(range(10_000)),
        "status": "success",
        "report": {"html": "<p>text</p>" * 500, "title": "Sales"},
    }
)
print(report.breakdown())
print()
print("Largest texts at any depth:")
for part in report.top_contributors(3, kind="string", nested=True):
    print(f"  {part.path}: {part.size_bytes} bytes, {part.percent}%")
