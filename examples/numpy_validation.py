"""NumPy numbers are fine for Airflow, arrays are not. Needs NumPy."""

import numpy as np

from wisen_airflowxcomguard import XComGuard

guard = XComGuard(serializer="airflow")
print("Scalar:", guard.inspect({"mean": np.float64(1.5)}).status.value)
print("Array:", guard.inspect({"values": np.zeros((100, 20))}).to_text())
