package sehe.authentication
import future.keywords

# Framework: SeHE
# Control ID: SC-09
# Policy Reference: Authentication Policy – §7.3
# Enforcement Mode: Runtime
# Evidence Type: Session Logs

deny contains {"msg": "SC-09 violation detected", "metadata": {"id": "SC-09"}} if {
  session := input.active_sessions[_]
  session.idle_minutes > 30
}
