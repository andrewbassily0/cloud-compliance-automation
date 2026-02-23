package sehe.information_security

# Framework: SeHE
# Control ID: SC-04
# Policy Reference: Information Security Policy – §4.3
# Enforcement Mode: Runtime
# Evidence Type: Audit Logs / Application Logs

violation if {
  event := input.events[_]
  event.type == "emergency_access"
  not event.audited
}
