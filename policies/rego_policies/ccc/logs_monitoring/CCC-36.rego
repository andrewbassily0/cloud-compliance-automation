package ccc.logs_monitoring
import future.keywords

# Framework: CCC
# Control ID: CCC-36
# Policy Reference: 2-11 Cybersecurity Event Logs and Monitoring Management
# Enforcement Mode: Runtime
# Evidence Type: Audit Logs

deny contains {"msg": "CCC-36 violation detected", "metadata": {"id": "CCC-36"}} if {
  op := input.operations[_]
  op.is_privileged == true
  not op.is_logged
}
