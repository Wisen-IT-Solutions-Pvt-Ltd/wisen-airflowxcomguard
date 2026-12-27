"""Find fields that look like credentials. Their values never appear in a report."""

from wisen_airflowxcomguard import XComGuard

payload = {
    "username": "service-user",
    "api_key": "example-secret",
    "source": "postgresql://etl:example@db/warehouse",
    "next_page": {"token": "page-2"},
}

guard = XComGuard(detect_secret_values=True, secret_allowlist=["$.next_page.token"])
print(guard.inspect(payload).to_text())
