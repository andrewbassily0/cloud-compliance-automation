package ccc.logs_monitoring

# Framework: CCC
# Control ID: CCC-32
# Policy Reference: 2-11 Cybersecurity Event Logs and Monitoring Management
# Enforcement Mode: IaC
# Evidence Type: Cloud Provider Config

violation if {
  account := input.cloud_accounts[_]
  account.config.platform_logging.enabled == false
}
