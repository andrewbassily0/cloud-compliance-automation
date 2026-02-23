package sehe.authentication

# Framework: SeHE
# Control ID: SC-12
# Policy Reference: Authentication Policy – §7.3
# Enforcement Mode: Runtime
# Evidence Type: Access Logs

violation if {
  event := input.access_logs[_]
  event.resource.contains_phi == true
  not (event.user.id; event.system.id)
}
