package ccc.logs_monitoring

# Framework: CCC
# Control ID: CCC-34
# Policy Reference: 2-11 Cybersecurity Event Logs and Monitoring Management
# Enforcement Mode: IaC
# Evidence Type: Cloud Provider Config

violation if {
  dest := input.log_destinations[_]
  dest.is_audit_destination == true
  dest.config.protection.immutable == false
}
