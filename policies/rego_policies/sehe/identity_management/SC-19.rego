package sehe.identity_management
import future.keywords

# Framework: SeHE
# Control ID: SC-19
# Policy Reference: Identity Management Policy – §6.3
# Enforcement Mode: Runtime
# Evidence Type: HR System / Identity Provider

deny contains {"msg": "SC-19 violation detected", "metadata": {"id": "SC-19"}} if {
  user := input.users[_]
  user.role_changed == true
  user.access_rights_updated == false
}
