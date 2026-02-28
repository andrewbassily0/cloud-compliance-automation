package ccc.mobile_security
import future.keywords

# Framework: CCC
# Control ID: CCC-19
# Policy Reference: 2-5 Mobile Devices Security
# Enforcement Mode: Runtime
# Evidence Type: MDM Logs / Authentication Logs

deny contains {"msg": "CCC-19 violation detected", "metadata": {"id": "CCC-19"}} if {
  access := input.access_logs[_]
  access.device.type == "mobile"
  not access.device.is_mdm_enrolled
}
