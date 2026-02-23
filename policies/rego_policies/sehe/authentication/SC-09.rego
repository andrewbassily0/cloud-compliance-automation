package sehe.authentication

# Framework: SeHE
# Control ID: SC-09
# Policy Reference: Authentication Policy – §7.3
# Enforcement Mode: Runtime
# Evidence Type: Session Logs

violation if {
  session := input.active_sessions[_]
  session.idle_minutes > 30
}
