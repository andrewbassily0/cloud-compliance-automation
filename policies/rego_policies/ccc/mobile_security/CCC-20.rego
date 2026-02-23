package ccc.mobile_security

# Framework: CCC
# Control ID: CCC-20
# Policy Reference: 2-5 Mobile Devices Security
# Enforcement Mode: Runtime
# Evidence Type: MDM Policy Compliance Reports

violation if {
  device := input.mdm_devices[_]
  device.compliance.screen_lock_enabled == false
}
