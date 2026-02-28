package hipaa.audit_controls
import future.keywords

# Framework: HIPAA
# Control ID: TC-07
# Policy Reference: §164.312(b) – Audit Controls (Admin Actions Logged)
# Enforcement Mode: Runtime
# Evidence Type: Audit Trails / CloudTrail

deny contains {"msg": "TC-07 violation detected", "metadata": {"id": "TC-07"}} if {
  action := input.actions[_]
  action.user.is_admin == true
  not logged_action[action.id]
}
logged_action[id] { id := input.audit_logs[_].action_id }
