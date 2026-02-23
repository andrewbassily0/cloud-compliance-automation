package ccc.system_protection

# Framework: CCC
# Control ID: CCC-10
# Policy Reference: 2-3 Information System Protection
# Enforcement Mode: Runtime
# Evidence Type: Vulnerability Scanners / Agent State Reports

violation if {
  instance := input.instances[_]
  baseline := input.baselines[instance.baseline_id]
  svc := instance.running_services[_]
  not baseline.approved_services[svc]
}
