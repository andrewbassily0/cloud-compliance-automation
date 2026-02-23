package sehe.authentication

# Framework: SeHE
# Control ID: SC-08
# Policy Reference: Authentication Policy – §7.3
# Enforcement Mode: Runtime
# Evidence Type: Audit Logs

violation if {
  event := input.access_events[_]
  event.type == "emergency_access"
  not event.logged
}
