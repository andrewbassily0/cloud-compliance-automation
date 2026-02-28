package sehe.authentication
import future.keywords

# Framework: SeHE
# Control ID: SC-12
# Policy Reference: Authentication Policy – §7.3
# Enforcement Mode: Runtime
# Evidence Type: Access Logs

deny contains {"msg": "SC-12 violation detected", "metadata": {"id": "SC-12"}} if {
  event := input.access_logs[_]
  event.resource.contains_phi == true
  not event.user.id
  not event.system.id
}
