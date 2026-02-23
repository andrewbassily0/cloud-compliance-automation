package hipaa.access_control

# Framework: HIPAA
# Control ID: TC-03
# Policy Reference: §164.312(a)(2)(iii) – Automatic Logoff
# Enforcement Mode: Runtime
# Evidence Type: Session Logs

default timeout := 30
violation if {
  session := input.active_sessions[_]
  session.accessing_ephi == true
  session.idle_minutes > timeout
}
