package sehe.audit

# Framework: SeHE
# Control ID: SC-17
# Policy Reference: Audit Policy – §9.3
# Enforcement Mode: Runtime
# Evidence Type: Audit Logs

violation if {
  log := input.audit_logs[_]
  log.event.type == "break_glass_access"
  not log.flags.emergency_review
}
