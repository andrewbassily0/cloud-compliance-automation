package sehe.information_security
import future.keywords

# Framework: SeHE
# Control ID: SC-02
# Policy Reference: Information Security Policy – §4.3
# Enforcement Mode: Runtime
# Evidence Type: Session Logs / App Config

default timeout := 30
deny contains {"msg": "SC-02 violation detected", "metadata": {"id": "SC-02"}} if {
  session := input.active_sessions[_]
  session.idle_minutes > timeout
}
