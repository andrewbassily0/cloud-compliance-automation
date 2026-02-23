package ccc.mobile_security

# Framework: CCC
# Control ID: CCC-18
# Policy Reference: 2-5 Mobile Devices Security
# Enforcement Mode: Runtime
# Evidence Type: MDM Logs / NAC Logs

violation if {
  device := input.connected_devices[_]
  not input.inventory[device.id]
}
