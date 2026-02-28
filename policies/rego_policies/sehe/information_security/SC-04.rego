package sehe.information_security
import future.keywords

# Framework: SeHE
# Control ID: SC-04
# Policy Reference: Information Security Policy – §4.3
# Enforcement Mode: Runtime
# Evidence Type: Audit Logs / Application Logs

deny contains {"msg": "SC-04 violation detected", "metadata": {"id": "SC-04"}} if {
  event := input.events[_]
  event.type == "emergency_access"
  not event.audited
}
