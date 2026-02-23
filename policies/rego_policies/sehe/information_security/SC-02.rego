package sehe.information_security

# Framework: SeHE
# Control ID: SC-02
# Policy Reference: Information Security Policy – §4.3
# Enforcement Mode: Runtime
# Evidence Type: Session Logs / App Config

default timeout := 30
violation if {
  session := input.active_sessions[_]
  session.idle_minutes > timeout
}
