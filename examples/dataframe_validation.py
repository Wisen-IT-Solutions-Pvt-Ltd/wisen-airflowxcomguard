"""Detect a pandas DataFrame. Needs pandas."""

import pandas as pd

from wisen_airflowxcomguard import XComGuard

frame = pd.DataFrame({"id": range(100_000), "amount": 1.5})
print(XComGuard(serializer="airflow").inspect({"orders": frame}).to_text())
