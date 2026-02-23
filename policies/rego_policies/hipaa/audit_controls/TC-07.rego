package hipaa.audit_controls

# Framework: HIPAA
# Control ID: TC-07
# Policy Reference: §164.312(b) – Audit Controls (Admin Actions Logged)
# Enforcement Mode: Runtime
# Evidence Type: Audit Trails / CloudTrail

violation if {
  action := input.actions[_]
  action.user.is_admin == true
  not logged_action[action.id]
}
logged_action[id] { id := input.audit_logs[_].action_id }
