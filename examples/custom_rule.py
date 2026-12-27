"""A rule of your own: every dictionary must name the system it came from."""

from wisen_airflowxcomguard import Finding, InspectionContext, Recommendation, Severity, XComGuard


class SourceRequired:
    rule_id = "ACME_SOURCE_REQUIRED"

    def evaluate(self, context: InspectionContext) -> list[Finding]:
        if not isinstance(context.value, dict) or "source" in context.value:
            return []
        advice = Recommendation("add_source", "Add the name of the source system.")
        return [Finding(self.rule_id, Severity.ERROR, "$", "The source is missing.", advice)]


guard = XComGuard()
guard.register_rule(SourceRequired())
print(guard.inspect({"rows": 5}).to_text())
