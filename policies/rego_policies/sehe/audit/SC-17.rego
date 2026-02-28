package sehe.audit
import future.keywords

# Framework: SeHE
# Control ID: SC-17
# Policy Reference: Audit Policy – §9.3
# Enforcement Mode: Runtime
# Evidence Type: Audit Logs

deny contains {"msg": "SC-17 violation detected", "metadata": {"id": "SC-17"}} if {
  log := input.audit_logs[_]
  log.event.type == "break_glass_access"
  not log.flags.emergency_review
}
