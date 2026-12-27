"""One policy for a whole project."""

from wisen_airflowxcomguard import Policies, XComGuard

PROJECT_POLICY = Policies.strict().with_overrides(
    max_bytes="16KiB",
    secret_key_patterns=["^acme_.*_code$"],
    severities={"XCOM_LARGE_COLLECTION": "error"},
)

guard = XComGuard(PROJECT_POLICY)
for payload in ({"rows": 5}, {"rows": list(range(1500))}, {"acme_door_code": "1234"}):
    report = guard.inspect(payload)
    print(report.status.value, [finding.rule_id for finding in report.findings])
