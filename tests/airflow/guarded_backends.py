"""XCom backends for the test runs, selected with AIRFLOW__CORE__XCOM_BACKEND."""

import os

from wisen_airflowxcomguard import guard_xcom_backend

try:
    from airflow.sdk.bases.xcom import BaseXCom
except ImportError:
    from airflow.models.xcom import BaseXCom

Guarded = guard_xcom_backend(BaseXCom, max_bytes="1KiB", mode="strict")

if os.environ.get("AIRFLOW__COMMON_IO__XCOM_OBJECTSTORAGE_PATH"):
    from airflow.providers.common.io.xcom.backend import XComObjectStorageBackend

    GuardedStorage = guard_xcom_backend(
        XComObjectStorageBackend, max_bytes="1KiB", max_offloaded_bytes=None, mode="strict"
    )
