package hipaa.access_control

# Framework: HIPAA
# Control ID: TC-01
# Policy Reference: §164.312(a)(1) – Access Control
# Enforcement Mode: Runtime
# Evidence Type: Access Logs / Audit Trails

violation if {
  event := input.access_logs[_]
  event.resource.contains_ephi == true
  not event.user.id
}
