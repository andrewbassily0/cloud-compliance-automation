package ccc.logs_monitoring

# Framework: CCC
# Control ID: CCC-36
# Policy Reference: 2-11 Cybersecurity Event Logs and Monitoring Management
# Enforcement Mode: Runtime
# Evidence Type: Audit Logs

violation if {
  op := input.operations[_]
  op.is_privileged == true
  not op.is_logged
}
