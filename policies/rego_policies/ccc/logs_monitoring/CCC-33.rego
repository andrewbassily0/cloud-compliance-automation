package ccc.logs_monitoring

# Framework: CCC
# Control ID: CCC-33
# Policy Reference: 2-11 Cybersecurity Event Logs and Monitoring Management
# Enforcement Mode: IaC
# Evidence Type: System / App Config

violation if {
  system := input.systems[_]
  system.config.logging.log_login_attempts == false
}
