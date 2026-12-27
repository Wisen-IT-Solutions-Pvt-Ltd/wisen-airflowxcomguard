"""Mistakes for ``xcomguard lint``. This file is never executed."""

import pandas as pd
import requests
from airflow.sdk import task


@task
def load_orders():
    orders = pd.read_csv("orders.csv")
    return orders


@task
def call_api():
    return {"status": "ok", "body": requests.get("https://example.com", timeout=10).json()}


@task
def numbers():
    return (number * 2 for number in range(10))
