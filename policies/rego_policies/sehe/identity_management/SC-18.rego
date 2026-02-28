package sehe.identity_management
import future.keywords

# Framework: SeHE
# Control ID: SC-18
# Policy Reference: Identity Management Policy – §6.3
# Enforcement Mode: Runtime
# Evidence Type: HR System / Identity Provider

deny contains {"msg": "SC-18 violation detected", "metadata": {"id": "SC-18"}} if {
  user := input.users[_]
  user.employment_status == "terminated"
  user.account_status == "active"
}
