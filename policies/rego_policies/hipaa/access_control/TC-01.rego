package hipaa.access_control
import future.keywords

# Framework: HIPAA
# Control ID: TC-01
# Policy Reference: §164.312(a)(1) – Access Control
# Enforcement Mode: Runtime
# Evidence Type: Access Logs / Audit Trails

deny contains {"msg": "TC-01 violation detected", "metadata": {"id": "TC-01"}} if {
  event := input.access_logs[_]
  event.resource.contains_ephi == true
  not event.user.id
}
