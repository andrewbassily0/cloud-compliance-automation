package hipaa.audit_controls

# Framework: HIPAA
# Control ID: TC-06
# Policy Reference: §164.312(b) – Audit Controls (ePHI Actions Logged)
# Enforcement Mode: Runtime
# Evidence Type: Application Logs / DB Logs

violation if {
  action := input.ephi_actions[_]
  not logged_action[action.id]
}
logged_action[id] { id := input.audit_logs[_].action_id }
