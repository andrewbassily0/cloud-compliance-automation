package sehe.identity_management

# Framework: SeHE
# Control ID: SC-19
# Policy Reference: Identity Management Policy – §6.3
# Enforcement Mode: Runtime
# Evidence Type: HR System / Identity Provider

violation if {
  user := input.users[_]
  user.role_changed == true
  user.access_rights_updated == false
}
