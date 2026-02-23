package ccc.logs_monitoring

# Framework: CCC
# Control ID: CCC-38
# Policy Reference: 2-11 Cybersecurity Event Logs and Monitoring Management
# Enforcement Mode: IaC
# Evidence Type: SIEM / Monitoring Config

violation if {
  etype := input.critical_event_types[_]
  not input.alert_rules[etype]
}
