package ccc.system_protection
import future.keywords

# Framework: CCC
# Control ID: CCC-10
# Policy Reference: 2-3 Information System Protection
# Enforcement Mode: Runtime
# Evidence Type: Vulnerability Scanners / Agent State Reports

deny contains {"msg": "CCC-10 violation detected", "metadata": {"id": "CCC-10"}} if {
  instance := input.instances[_]
  baseline := input.baselines[instance.baseline_id]
  svc := instance.running_services[_]
  not baseline.approved_services[svc]
}
