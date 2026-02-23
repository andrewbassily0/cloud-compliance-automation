package ccc.logs_monitoring

# Framework: CCC
# Control ID: CCC-35
# Policy Reference: 2-11 Cybersecurity Event Logs and Monitoring Management
# Enforcement Mode: IaC
# Evidence Type: SIEM Config / Log Forwarding Config

violation if {
  src := input.log_sources[_]
  src.is_critical_cts_source == true
  not src.is_ingested_by_siem
}
