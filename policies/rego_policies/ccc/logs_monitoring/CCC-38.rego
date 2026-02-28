package ccc.logs_monitoring
import future.keywords

# Framework: CCC
# Control ID: CCC-38
# Policy Reference: 2-11 Cybersecurity Event Logs and Monitoring Management
# Enforcement Mode: IaC
# Evidence Type: SIEM / Monitoring Config

deny contains {"msg": "CCC-38 violation detected", "metadata": {"id": "CCC-38"}} if {
  etype := input.critical_event_types[_]
  not input.alert_rules[etype]
}
