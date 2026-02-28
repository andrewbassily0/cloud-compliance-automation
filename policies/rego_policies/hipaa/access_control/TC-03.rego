package hipaa.access_control
import future.keywords

# Framework: HIPAA
# Control ID: TC-03
# Policy Reference: §164.312(a)(2)(iii) – Automatic Logoff
# Enforcement Mode: Runtime
# Evidence Type: Session Logs

default timeout := 30
deny contains {"msg": "TC-03 violation detected", "metadata": {"id": "TC-03"}} if {
  session := input.active_sessions[_]
  session.accessing_ephi == true
  session.idle_minutes > timeout
}
