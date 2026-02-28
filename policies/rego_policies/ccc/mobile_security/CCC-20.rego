package ccc.mobile_security
import future.keywords

# Framework: CCC
# Control ID: CCC-20
# Policy Reference: 2-5 Mobile Devices Security
# Enforcement Mode: Runtime
# Evidence Type: MDM Policy Compliance Reports

deny contains {"msg": "CCC-20 violation detected", "metadata": {"id": "CCC-20"}} if {
  device := input.mdm_devices[_]
  device.compliance.screen_lock_enabled == false
}
