package ccc.mobile_security

# Framework: CCC
# Control ID: CCC-19
# Policy Reference: 2-5 Mobile Devices Security
# Enforcement Mode: Runtime
# Evidence Type: MDM Logs / Authentication Logs

violation if {
  access := input.access_logs[_]
  access.device.type == "mobile"
  not access.device.is_mdm_enrolled
}
