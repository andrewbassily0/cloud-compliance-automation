package sehe.identity_management

# Framework: SeHE
# Control ID: SC-18
# Policy Reference: Identity Management Policy – §6.3
# Enforcement Mode: Runtime
# Evidence Type: HR System / Identity Provider

violation if {
  user := input.users[_]
  user.employment_status == "terminated"
  user.account_status == "active"
}
