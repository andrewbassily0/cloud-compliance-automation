package ccc.mobile_security
import future.keywords

# Framework: CCC
# Control ID: CCC-18
# Policy Reference: 2-5 Mobile Devices Security
# Enforcement Mode: Runtime
# Evidence Type: MDM Logs / NAC Logs

deny contains {"msg": "CCC-18 violation detected", "metadata": {"id": "CCC-18"}} if {
  device := input.connected_devices[_]
  not input.inventory[device.id]
}
