package sehe.authentication
import future.keywords

# Framework: SeHE
# Control ID: SC-08
# Policy Reference: Authentication Policy – §7.3
# Enforcement Mode: Runtime
# Evidence Type: Audit Logs

deny contains {"msg": "SC-08 violation detected", "metadata": {"id": "SC-08"}} if {
  event := input.access_events[_]
  event.type == "emergency_access"
  not event.logged
}
